#	$OpenBSD: penalty.sh,v 1.8 2026/12/18 03:23:19 djm Exp $
#	Placed in the Public Domain.

tid="penalties"

grep -vi PerSourcePenalties $OBJ/sshd_config > $OBJ/sshd_config.bak
cp $OBJ/authorized_keys_${USER} $OBJ/authorized_keys_${USER}.bak

conf() {
	test -z "$PIDFILE" || stop_sshd
	(cat $OBJ/sshd_config.bak ;
	 echo "PerSourcePenalties $@") > $OBJ/sshd_config
	cp $OBJ/authorized_keys_${USER}.bak $OBJ/authorized_keys_${USER}
	start_sshd
}

conf "authfail:300s min:350s max:900s"

verbose "test connect"
${SSH} -F $OBJ/ssh_config somehost true || fatal "basic connect failed"

verbose "penalty for authentication failure"

# Fail authentication once
cat /dev/null > $OBJ/authorized_keys_${USER}
${SSH} -F $OBJ/ssh_config somehost true && fatal "noauth connect succeeded"
cp $OBJ/authorized_keys_${USER}.bak $OBJ/authorized_keys_${USER}
sleep 2

# Should be below penalty threshold
${SSH} -F $OBJ/ssh_config somehost true || fatal "authfail not expired"
sleep 2

# Fail authentication again; penalty should activate
cat /dev/null > $OBJ/authorized_keys_${USER}
${SSH} -F $OBJ/ssh_config somehost true && fatal "noauth connect succeeded"
cp $OBJ/authorized_keys_${USER}.bak $OBJ/authorized_keys_${USER}
sleep 2

# These should be refused by the active penalty
${SSH} -F $OBJ/ssh_config somehost true && fail "authfail not rejected"
${SSH} -F $OBJ/ssh_config somehost true && fail "repeat authfail not rejected"

conf "noauth:100s"
${SSH} -F $OBJ/ssh_config somehost true || fatal "basic connect failed"
verbose "penalty for no authentication"
${SSHKEYSCAN} -t ssh-ed25519 -p $PORT 127.0.0.1 >/dev/null || fatal "keyscan failed"
sleep 2

# Repeat attempt should be penalised
${SSHKEYSCAN} -t ssh-ed25519 -p $PORT 127.0.0.1 >/dev/null 2>&1 && fail "keyscan not rejected"

# Authentication failures and invalid users must still incur their penalty
# if the connection stalls until LoginGraceTime expires.
(grep -vi LoginGraceTime $OBJ/sshd_config.bak ;
 echo "LoginGraceTime 5s") > $OBJ/sshd_config.grace
mv $OBJ/sshd_config.grace $OBJ/sshd_config.bak

(grep -vi IdentityFile $OBJ/ssh_config ;
 echo "IdentityFile $OBJ/ssh-ed25519") > $OBJ/ssh_config.onekey
cat > $OBJ/askpass-stall.sh <<EOD
#!/bin/sh
sleep 12
EOD
chmod 700 $OBJ/askpass-stall.sh

verbose "penalty for authfail before LoginGraceTime"
conf "authfail:300s"
${SSH} -F $OBJ/ssh_config somehost true || fatal "basic connect failed"
cat /dev/null > $OBJ/authorized_keys_${USER}
env SSH_ASKPASS=$OBJ/askpass-stall.sh SSH_ASKPASS_REQUIRE=force \
    ${SSH} -F $OBJ/ssh_config.onekey -oBatchMode=no \
    -oPasswordAuthentication=yes \
    -oPreferredAuthentications=publickey,password somehost true && \
    fatal "noauth connect succeeded"
cp $OBJ/authorized_keys_${USER}.bak $OBJ/authorized_keys_${USER}
sleep 2
${SSH} -F $OBJ/ssh_config somehost true && \
    fail "authfail before LoginGraceTime not rejected"

verbose "penalty for invaliduser before LoginGraceTime"
conf "invaliduser:300s"
${SSH} -F $OBJ/ssh_config somehost true || fatal "basic connect failed"
env SSH_ASKPASS=$OBJ/askpass-stall.sh SSH_ASKPASS_REQUIRE=force \
    ${SSH} -F $OBJ/ssh_config.onekey -oBatchMode=no \
    -oPasswordAuthentication=yes \
    -oPreferredAuthentications=publickey,password \
    -l nonexistent_user_penalty somehost true && \
    fatal "invaliduser connect succeeded"
sleep 2
${SSH} -F $OBJ/ssh_config somehost true && \
    fail "invaliduser before LoginGraceTime not rejected"

verbose "penalty for noauth before LoginGraceTime"
conf "noauth:300s"
${SSH} -F $OBJ/ssh_config somehost true || fatal "basic connect failed"
(echo "SSH-2.0-OpenSSH_10.0"; sleep 12) | $NC 127.0.0.1 $PORT >/dev/null 2>&1
sleep 2
${SSH} -F $OBJ/ssh_config somehost true && \
    fail "noauth before LoginGraceTime not rejected"

rm -f $OBJ/ssh_config.onekey $OBJ/askpass-stall.sh
