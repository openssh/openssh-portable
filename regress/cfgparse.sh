#	$OpenBSD: cfgparse.sh,v 1.15 2026/12/15 11:52:25 djm Exp $
#	Placed in the Public Domain.

tid="sshd config parse"

# We need to use the keys generated for the regression test because sshd -T
# will fail if we're not running with SUDO (no permissions for real keys) or
# if we are running tests on a system that has never had sshd installed
# because the keys won't exist.

grep "HostKey " $OBJ/sshd_config > $OBJ/sshd_config_minimal
SSHD_KEYS="`cat $OBJ/sshd_config_minimal`"

verbose "reparse minimal config"
($SUDO ${SSHD} -T -f $OBJ/sshd_config_minimal >$OBJ/sshd_config.1 &&
 $SUDO ${SSHD} -T -f $OBJ/sshd_config.1 >$OBJ/sshd_config.2 &&
 diff $OBJ/sshd_config.1 $OBJ/sshd_config.2) || fail "reparse minimal config"

verbose "reparse regress config"
($SUDO ${SSHD} -T -f $OBJ/sshd_config >$OBJ/sshd_config.1 &&
 $SUDO ${SSHD} -T -f $OBJ/sshd_config.1 >$OBJ/sshd_config.2 &&
 diff $OBJ/sshd_config.1 $OBJ/sshd_config.2) || fail "reparse regress config"

# Detect IPv6 support and if found, define variables for the needed
# config lines.  This allows tests to also work on Portable platforms
# lacking IPv6 support without having diffs that make syncs harder.
if ${SSH} -Qaddressfamily | grep inet6 >/dev/null; then
	trace "IPv6 support detected"
	LISTENADDRESS_IPV6_LOOPBACK="listenaddress ::1"
	LISTENADDRESS_IPV6_LOOPBACK_1234="listenaddress [::1]:1234"
	LISTENADDRESS_IPV6_LOOPBACK_5678="listenaddress [::1]:5678"
else
	trace "IPv6 support NOT detected"
fi

verbose "listenaddress order"
# expected output
egrep -v '^$' > $OBJ/sshd_config.0 <<EOD
listenaddress 1.2.3.4:1234
listenaddress 1.2.3.4:5678
$LISTENADDRESS_IPV6_LOOPBACK_1234
$LISTENADDRESS_IPV6_LOOPBACK_5678
EOD

# test input sets.  should all result in the output above.
# test 1: addressfamily and port first
egrep -v '^$' > $OBJ/sshd_config.1 <<EOD
${SSHD_KEYS}
addressfamily any
port 1234
port 5678
listenaddress 1.2.3.4
$LISTENADDRESS_IPV6_LOOPBACK
EOD
($SUDO ${SSHD} -T -f $OBJ/sshd_config.1 | \
 grep -i '^listenaddress ' >$OBJ/sshd_config.2 &&
 diff -i $OBJ/sshd_config.0 $OBJ/sshd_config.2) || \
 fail "listenaddress order 1"

# test 2: listenaddress first
cat > $OBJ/sshd_config.1 <<EOD
${SSHD_KEYS}
listenaddress 1.2.3.4
$LISTENADDRESS_IPV6_LOOPBACK
port 1234
port 5678
addressfamily any
EOD
($SUDO ${SSHD} -T -f $OBJ/sshd_config.1 | \
 grep -i '^ListenAddress ' >$OBJ/sshd_config.2 &&
 diff -i $OBJ/sshd_config.0 $OBJ/sshd_config.2) || \
 fail "listenaddress order 2"

# Check idempotence of MaxStartups
verbose "maxstartups idempotent"
echo "maxstartups 1:2:3" > $OBJ/sshd_config.0
cat > $OBJ/sshd_config.1 <<EOD
${SSHD_KEYS}
MaxStartups 1:2:3
MaxStartups 8:16:32
EOD
($SUDO ${SSHD} -T -f $OBJ/sshd_config.1 | \
 grep -i '^maxstartups ' >$OBJ/sshd_config.2 &&
 diff -i $OBJ/sshd_config.0 $OBJ/sshd_config.2) || \
 fail "maxstartups idempotence"

# Reject trailing junk in MaxStartups and PerSourceNetBlockSize
verbose "reject malformed MaxStartups and PerSourceNetBlockSize"
for bad in 10:30:100junk 10:junk 10:30:100: 10::100 ; do
	cat >$OBJ/sshd_config.1 <<EOD
${SSHD_KEYS}
MaxStartups $bad
EOD
	$SUDO ${SSHD} -tq -f $OBJ/sshd_config.1 2>/dev/null && \
	    fail "accepted invalid MaxStartups $bad"
done
for bad in 24junk 24:64junk 24:junk 24:64:1 ; do
	cat >$OBJ/sshd_config.1 <<EOD
${SSHD_KEYS}
PerSourceNetBlockSize $bad
EOD
	$SUDO ${SSHD} -tq -f $OBJ/sshd_config.1 2>/dev/null && \
	    fail "accepted invalid PerSourceNetBlockSize $bad"
done
cat >$OBJ/sshd_config.1 <<EOD
${SSHD_KEYS}
MaxStartups 10:30:100
PerSourceNetBlockSize 24:64
EOD
$SUDO ${SSHD} -tq -f $OBJ/sshd_config.1 || \
    fail "rejected valid MaxStartups/PerSourceNetBlockSize"

# Removal of the entire default algorithm set is an error.
verbose "remove all algorithms"
cat > $OBJ/sshd_config.1 <<EOD
${SSHD_KEYS}
PubkeyAcceptedAlgorithms -*
EOD
$SUDO ${SSHD} -tq -f $OBJ/sshd_config.1 && \
 fail "pubkeyacceptedalgorithms empty after removal accepted"

# cleanup
rm -f $OBJ/sshd_config.[012]
