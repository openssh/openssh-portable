#	$OpenBSD: knownhosts.sh,v 1.2 2023/02/09 09:55:33 dtucker Exp $
#	Placed in the Public Domain.

tid="known hosts"

opts="-F $OBJ/ssh_proxy"

trace "test initial connection"
${SSH} $opts somehost true || fail "initial connection"

trace "learn hashed known host"
>$OBJ/known_hosts
${SSH} -ohashknownhosts=yes -o stricthostkeychecking=no $opts somehost true \
   || fail "learn hashed known_hosts"

trace "test hashed known hosts"
${SSH} $opts somehost true || fail "reconnect with hashed known hosts"

trace "no newline at end of known_hosts"
printf "something" >$OBJ/known_hosts
${SSH} $opts -ostricthostkeychecking=no somehost true \
    || fail "hostkey update, missing newline, no strict"
${SSH} $opts -ostricthostkeychecking=yes somehost true \
    || fail "reconnect after adding with missing newline"

trace "newline at end of known_hosts"
printf "something\n" >$OBJ/known_hosts
${SSH} $opts -ostricthostkeychecking=no somehost true \
    || fail "hostkey update, newline, no strict"
${SSH} $opts -ostricthostkeychecking=yes somehost true \
    || fail "reconnect after adding without missing newline"
lines=`wc -l <$OBJ/known_hosts`
if [ $lines -ne 2 ]; then
	fail "expected 2 lines in known_hosts, found $lines"
fi

# The name and address are recorded together when CheckHostIP is enabled.
# It is not used for loopback addresses, so connect to 0.0.0.0 instead. Nor is
# it used if the name and address are the same, which they are for port 22.
trace "long host name with CheckHostIP"
start_sshd
name=`awk 'BEGIN { for (i = 0; i < 995; i++) printf "x" }'`.wanted
opts="-F $OBJ/ssh_config -o Hostname=0.0.0.0 -o HashKnownHosts=no"
>$OBJ/known_hosts
if [ "$PORT" -ne 22 ] && \
    ${SSH} $opts -o StrictHostKeyChecking=no somehost true 2>/dev/null; then
	>$OBJ/known_hosts
	${SSH} $opts -o CheckHostIP=yes -o HostKeyAlias=$name \
	    -o StrictHostKeyChecking=no somehost true || \
		fail "learn long host name"
	${SSHKEYGEN} -F $name -f $OBJ/known_hosts >/dev/null || \
		fail "long host name not recorded"
	${SSHKEYGEN} -F "[0.0.0.0]:$PORT" -f $OBJ/known_hosts >/dev/null || \
		fail "address not recorded with long host name"
else
	verbose "$tid: can't use 0.0.0.0, skipping CheckHostIP test"
fi
