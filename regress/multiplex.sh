#	$OpenBSD: multiplex.sh,v 1.48 2026/12/28 12:27:53 djm Exp $
#	Placed in the Public Domain.

tid="connection multiplexing"

trace "will use ProxyCommand $proxycmd"
make_tmpdir
CTL=${SSH_REGRESS_TMP}/ctl-sock

if config_defined DISABLE_FD_PASSING ; then
	skip "not supported on this platform (FD passing disabled)"
fi

P=3301  # test port

wait_for_mux_master_ready()
{
	for i in 1 2 3 4 5 6 7 8 9; do
		test -S "$CTL" && break
		sleep $i
	done
	# Bound the hello exchange and disable fallback to a direct connection.
	${SSH} -F $OBJ/ssh_config -S $CTL -Ocheck -oConnectTimeout=10 \
	    -oProxyCommand=false otherhost >/dev/null 2>&1 ||
	    fatal "mux master never becomes ready"
}

maybe_add_scp_path_to_sshd
enable_all_kexes_in_sshd
start_sshd

start_mux_master()
{
	trace "start master, fork to background"
	${SSH} -Nn2 -MS$CTL -F $OBJ/ssh_config -oSendEnv="_XXX_TEST" "$@" \
	    somehost -E $TEST_REGRESS_LOGFILE 2>&1 &
	# NB. $SSH_PID will be killed by test-exec.sh:cleanup on fatal errors.
	SSH_PID=$!
	wait_for_mux_master_ready
}

start_mux_master

verbose "test $tid: setenv"
trace "setenv over multiplexed connection"
_XXX_TEST=blah ${SSH} -F $OBJ/ssh_config -oSendEnv="_XXX_TEST" -S$CTL otherhost sh << 'EOF'
	test X"$_XXX_TEST" = X"blah"
EOF
if [ $? -ne 0 ]; then
	fail "environment not found"
fi

verbose "test $tid: envpass"
trace "env passing over multiplexed connection"
${SSH} -F $OBJ/ssh_config -oSetEnv="_XXX_TEST=foo" -S$CTL otherhost sh << 'EOF'
	test X"$_XXX_TEST" = X"foo"
EOF
if [ $? -ne 0 ]; then
	fail "environment not found"
fi

for mode in "" "-Oproxy"; do
	verbose "test $tid: transfer $mode"
	rm -f ${COPY}
	trace "ssh transfer over $mode multiplexed connection and check result"
	${SSH} $mode -F $OBJ/ssh_config -S$CTL otherhost cat ${DATA} > ${COPY}
	test -f ${COPY}		|| fail "ssh -Sctl: failed copy ${DATA}" 
	cmp ${DATA} ${COPY}	|| fail "ssh -Sctl: corrupted copy of ${DATA}"

	rm -f ${COPY}
	trace "ssh transfer over $mode multiplexed connection and check result"
	${SSH} $mode -F $OBJ/ssh_config -S $CTL otherhost cat ${DATA} > ${COPY}
	test -f ${COPY}		|| fail "ssh -S ctl: failed copy ${DATA}" 
	cmp ${DATA} ${COPY}	|| fail "ssh -S ctl: corrupted copy of ${DATA}"
done

rm -f ${COPY}
trace "sftp transfer over multiplexed connection and check result"
echo "get ${DATA} ${COPY}" | \
	${SFTP} -S ${SSH} -F $OBJ/ssh_config -oControlPath=$CTL otherhost >>$TEST_REGRESS_LOGFILE 2>&1
test -f ${COPY}			|| fail "sftp: failed copy ${DATA}" 
cmp ${DATA} ${COPY}		|| fail "sftp: corrupted copy of ${DATA}"

rm -f ${COPY}
trace "scp transfer over multiplexed connection and check result"
${SCP} -S ${SSH} -F $OBJ/ssh_config -oControlPath=$CTL otherhost:${DATA} ${COPY} >>$TEST_REGRESS_LOGFILE 2>&1
test -f ${COPY}			|| fail "scp: failed copy ${DATA}" 
cmp ${DATA} ${COPY}		|| fail "scp: corrupted copy of ${DATA}"

rm -f ${COPY}
verbose "test $tid: forward"
trace "forward over TCP/IP and check result"
$NC -N -l 127.0.0.1 $((${PORT} + 1)) < ${DATA} >`ssh_logfile nc` &
netcat_pid=$!
${SSH} -F $OBJ/ssh_config -S $CTL -Oforward -L127.0.0.1:$((${PORT} + 2)):127.0.0.1:$((${PORT} + 1)) otherhost >>$TEST_SSH_LOGFILE 2>&1
sleep 1  # XXX remove once race fixed
$NC 127.0.0.1 $((${PORT} + 2)) < /dev/null > ${COPY}
cmp ${DATA} ${COPY}		|| fail "ssh: corrupted copy of ${DATA}"
kill $netcat_pid 2>/dev/null
rm -f ${COPY} $OBJ/unix-[123].fwd

trace "forward over UNIX and check result"
$NC -N -Ul $OBJ/unix-1.fwd < ${DATA} > /dev/null &
netcat_pid=$!
${SSH} -F $OBJ/ssh_config -S $CTL -Oforward -L$OBJ/unix-2.fwd:$OBJ/unix-1.fwd otherhost >>$TEST_SSH_LOGFILE 2>&1
${SSH} -F $OBJ/ssh_config -S $CTL -Oforward -R$OBJ/unix-3.fwd:$OBJ/unix-2.fwd otherhost >>$TEST_SSH_LOGFILE 2>&1
sleep 1  # XXX remove once race fixed
$NC -U $OBJ/unix-3.fwd < /dev/null > ${COPY}
cmp ${DATA} ${COPY}		|| fail "ssh: corrupted copy of ${DATA}"
kill $netcat_pid 2>/dev/null
rm -f ${COPY} $OBJ/unix-[123].fwd

for mode in "" "-S $CTL"; do
	verbose "test $tid: stdio forward socket half-close ($mode)"
	rm -f ${COPY} ${COPY}.1
	$NC -N -l 127.0.0.1 $((${PORT} + 3)) < ${DATA} > ${COPY} &
	netcat_pid=$!
	sleep 1
	(sleep 1; cat ${DATA}) | \
	    $OBJ/sockpipe \
	    ${SSH} -F $OBJ/ssh_config $mode -W 127.0.0.1:$((${PORT} + 3)) otherhost \
	    > ${COPY}.1 2>>$TEST_SSH_LOGFILE
	r=$?
	for _i in 1 2 3 4 5; do
		kill -0 $netcat_pid 2>/dev/null || break
		sleep 1
	done
	kill $netcat_pid 2>/dev/null
	wait $netcat_pid 2>/dev/null
	if [ $r -ne 0 ]; then
		rm -f ${COPY} ${COPY}.1
		fail "stdio forward ($mode): exited with $r"
	fi
	if ! cmp ${DATA} ${COPY}.1; then
		rm -f ${COPY} ${COPY}.1
		fail "stdio forward ($mode): corrupted server->client data"
	fi
	if ! cmp ${DATA} ${COPY}; then
		rm -f ${COPY} ${COPY}.1
		fail "stdio forward ($mode): server did not receive client data after half-close"
	fi
done
rm -f ${COPY} ${COPY}.1

for s in 0 1 4 5 44; do
   for mode in "" "-Oproxy"; do
	trace "exit status $s over multiplexed connection ($mode)"
	verbose "test $tid: status $s ($mode)"
	${SSH} -F $OBJ/ssh_config -S $CTL $mode otherhost exit $s
	r=$?
	if [ $r -ne $s ]; then
		fail "exit code mismatch: $r != $s"
	fi

	# same with early close of stdout/err
	trace "exit status $s with early close over multiplexed connection ($mode)"
	${SSH} -F $OBJ/ssh_config -S $CTL -n $mode otherhost \
                exec sh -c \'"sleep 2; exec > /dev/null 2>&1; sleep 3; exit $s"\'
	r=$?
	if [ $r -ne $s ]; then
		fail "exit code (with sleep) mismatch: $r != $s"
	fi
   done
done

verbose "test $tid: proxy client dropped by master"
# A keepalive is a global request that the master refuses to relay, so the
# master drops the proxy client before the command's output arrives. The
# master must survive the late output.
trace "proxy client with keepalive over multiplexed connection"
${SSH} -F $OBJ/ssh_config -S $CTL -Oproxy -oServerAliveInterval=1 \
    otherhost 'sleep 3; echo late output' >>$TEST_REGRESS_LOGFILE 2>&1
${SSH} -F $OBJ/ssh_config -S $CTL otherhost 'sleep 4; exit 0' \
    || fail "master failed after dropping proxy client"

verbose "test $tid: cmd check"
${SSH} -F $OBJ/ssh_config -S $CTL -Ocheck otherhost >>$TEST_REGRESS_LOGFILE 2>&1 \
    || fail "check command failed" 

verbose "test $tid: cmd forward local (TCP)"
${SSH} -F $OBJ/ssh_config -S $CTL -Oforward -L $P:localhost:$PORT otherhost \
     || fail "request local forward failed"
sleep 1  # XXX remove once race fixed
${SSH} -F $OBJ/ssh_config -p$P otherhost true \
     || fail "connect to local forward port failed"
${SSH} -F $OBJ/ssh_config -S $CTL -Ocancel -L $P:localhost:$PORT otherhost \
     || fail "cancel local forward failed"
${SSH} -F $OBJ/ssh_config -p$P otherhost true \
     && fail "local forward port still listening"
${SSH} -F $OBJ/ssh_config -S $CTL -Ocancel -L $P:localhost:$PORT otherhost \
     >>$TEST_REGRESS_LOGFILE 2>&1 \
     && fail "cancel of nonexistent local forward succeeded"

verbose "test $tid: cmd forward remote (TCP)"
${SSH} -F $OBJ/ssh_config -S $CTL -Oforward -R $P:localhost:$PORT otherhost \
     || fail "request remote forward failed"
sleep 1  # XXX remove once race fixed
${SSH} -F $OBJ/ssh_config -p$P otherhost true \
     || fail "connect to remote forwarded port failed"
${SSH} -F $OBJ/ssh_config -S $CTL -Ocancel -R $P:localhost:$PORT otherhost \
     || fail "cancel remote forward failed"
${SSH} -F $OBJ/ssh_config -p$P otherhost true \
     && fail "remote forward port still listening"

verbose "test $tid: cmd forward local (UNIX)"
${SSH} -F $OBJ/ssh_config -S $CTL -Oforward -L $OBJ/unix-1.fwd:localhost:$PORT otherhost \
     || fail "request local forward failed"
sleep 1  # XXX remove once race fixed
echo "" | $NC -U $OBJ/unix-1.fwd | \
    grep "Invalid SSH identification string" >/dev/null 2>&1 \
     || fail "connect to local forward path failed"
${SSH} -F $OBJ/ssh_config -S $CTL -Ocancel -L $OBJ/unix-1.fwd:localhost:$PORT otherhost \
     || fail "cancel local forward failed"
N=$(echo "xyzzy" | $NC -U $OBJ/unix-1.fwd 2>&1 | grep "xyzzy" | wc -l)
test ${N} -eq 0 || fail "local forward path still listening"
rm -f $OBJ/unix-1.fwd

verbose "test $tid: cmd forward remote (UNIX)"
${SSH} -F $OBJ/ssh_config -S $CTL -Oforward -R $OBJ/unix-1.fwd:localhost:$PORT otherhost \
     || fail "request remote forward failed"
sleep 1  # XXX remove once race fixed
echo "" | $NC -U $OBJ/unix-1.fwd | \
    grep "Invalid SSH identification string" >/dev/null 2>&1 \
     || fail "connect to remote forwarded path failed"
${SSH} -F $OBJ/ssh_config -S $CTL -Ocancel -R $OBJ/unix-1.fwd:localhost:$PORT otherhost \
     || fail "cancel remote forward failed"
N=$(echo "xyzzy" | $NC -U $OBJ/unix-1.fwd 2>&1 | grep "xyzzy" | wc -l)
test ${N} -eq 0 || fail "remote forward path still listening"
rm -f $OBJ/unix-1.fwd

verbose "test $tid: rejected remote forward does not retain permission (mux)"
rm -f ${COPY} $OBJ/unix-[123].fwd
touch $OBJ/unix-1.fwd
${SSH} -F $OBJ/ssh_config -S $CTL -Oforward \
    -R $OBJ/unix-1.fwd:$OBJ/unix-2.fwd otherhost >>$TEST_REGRESS_LOGFILE 2>&1 \
    && fail "rejected mux remote forward unexpectedly succeeded"
rm -f $OBJ/unix-1.fwd
$NC -N -Ul $OBJ/unix-2.fwd < /dev/null > /dev/null &
bad_pid=$!
$NC -N -Ul $OBJ/unix-3.fwd < ${DATA} > /dev/null &
good_pid=$!
for i in 1 2 3 4 5; do
	test -S $OBJ/unix-2.fwd && test -S $OBJ/unix-3.fwd && break
	sleep 1
done
${SSH} -F $OBJ/ssh_config -S $CTL -Oforward \
    -R $OBJ/unix-1.fwd:$OBJ/unix-3.fwd otherhost >>$TEST_REGRESS_LOGFILE 2>&1 \
    || fail "replacement mux remote forward failed"
$NC -U $OBJ/unix-1.fwd < /dev/null > ${COPY}
cmp ${DATA} ${COPY} || fail "mux remote forward routed to rejected target"
${SSH} -F $OBJ/ssh_config -S $CTL -Ocancel \
    -R $OBJ/unix-1.fwd:$OBJ/unix-3.fwd otherhost >>$TEST_REGRESS_LOGFILE 2>&1 \
    || fail "cancel replacement mux remote forward failed"
kill $bad_pid $good_pid 2>/dev/null
wait $bad_pid $good_pid 2>/dev/null
rm -f ${COPY} $OBJ/unix-[123].fwd

verbose "test $tid: cmd conninfo"
conninfo=`${SSH} -F $OBJ/ssh_config -S $CTL -Oconninfo otherhost` \
     || fail "request remote forward failed"
if ! echo "$conninfo" | egrep -- "-> 127.0.0.1:$port" >/dev/null; then
       fail "conninfo"
fi

verbose "test $tid: cmd exit"
${SSH} -F $OBJ/ssh_config -S $CTL -Oexit otherhost >>$TEST_REGRESS_LOGFILE 2>&1 \
    || fail "send exit command failed" 

# Wait for master to exit
wait $SSH_PID
kill -0 $SSH_PID >/dev/null 2>&1 && fail "exit command failed"

verbose "test $tid: rejected remote forward does not retain permission (ssh)"
rm -f ${COPY} $OBJ/unix-[123].fwd
touch $OBJ/unix-1.fwd
start_mux_master -oExitOnForwardFailure=no -R $OBJ/unix-1.fwd:$OBJ/unix-2.fwd
rm -f $OBJ/unix-1.fwd
$NC -N -Ul $OBJ/unix-2.fwd < /dev/null > /dev/null &
bad_pid=$!
$NC -N -Ul $OBJ/unix-3.fwd < ${DATA} > /dev/null &
good_pid=$!
for i in 1 2 3 4 5; do
	test -S $OBJ/unix-2.fwd && test -S $OBJ/unix-3.fwd && break
	sleep 1
done
${SSH} -F $OBJ/ssh_config -S $CTL -Oforward \
    -R $OBJ/unix-1.fwd:$OBJ/unix-3.fwd otherhost >>$TEST_REGRESS_LOGFILE 2>&1 \
    || fail "replacement startup remote forward failed"
$NC -U $OBJ/unix-1.fwd < /dev/null > ${COPY}
cmp ${DATA} ${COPY} || fail "startup remote forward routed to rejected target"
${SSH} -F $OBJ/ssh_config -S $CTL -Ocancel \
    -R $OBJ/unix-1.fwd:$OBJ/unix-3.fwd otherhost >>$TEST_REGRESS_LOGFILE 2>&1 \
    || fail "cancel replacement startup remote forward failed"
kill $bad_pid $good_pid 2>/dev/null
wait $bad_pid $good_pid 2>/dev/null
rm -f ${COPY} $OBJ/unix-[123].fwd
${SSH} -F $OBJ/ssh_config -S $CTL -Oexit otherhost >>$TEST_REGRESS_LOGFILE 2>&1 \
    || fail "send exit command failed"
wait $SSH_PID
kill -0 $SSH_PID >/dev/null 2>&1 && fail "exit command failed"

# Enable compression and alternative kex for next conninfo test.
if $SSH -Q compression | grep zlib@openssh.com >/dev/null; then
	compression=yes
else
	compression=no
fi
echo compression $compression >>$OBJ/ssh_config
echo kexalgorithms curve25519-sha256 >>$OBJ/ssh_config
echo ciphers aes128-ctr >>$OBJ/ssh_config

# Restart master and test -O stop command with master using -N
verbose "test $tid: cmd stop"
trace "restart master, fork to background"
start_mux_master

verbose "test $tid: cmd conninfo algos"
conninfo=`${SSH} -F $OBJ/ssh_config -S $CTL -Oconninfo otherhost` \
     || fail "request remote forward failed"
if echo "$conninfo" | grep "kexalgorithm curve25519-sha256" >/dev/null &&
    echo "$conninfo" | grep "cipher aes128-ctr" >/dev/null; then
	trace "ok conninfo algos"
else
	fail "conninfo algos"
fi
if [ "$compression" = "yes" ]; then
	verbose "test $tid: cmd conninfo compression"
	if echo "$conninfo" | grep "compression zlib" >/dev/null &&
	    echo "$conninfo" | grep "compressed" >/dev/null; then
		trace "ok conninfo compression"
	else
		fail "conninfo compression"
	fi
fi

# start a long-running command then immediately request a stop
${SSH} -F $OBJ/ssh_config -S $CTL otherhost "sleep 10; exit 0" \
     >>$TEST_REGRESS_LOGFILE 2>&1 &
SLEEP_PID=$!
${SSH} -F$OBJ/ssh_config -S$CTL -Ostop otherhost >>$TEST_REGRESS_LOGFILE 2>&1 \
    || fail "send stop command failed"

# wait until both long-running command and master have exited.
wait $SLEEP_PID
[ $! != 0 ] || fail "waiting for concurrent command"
wait $SSH_PID
[ $! != 0 ] || fail "waiting for master stop"
kill -0 $SSH_PID >/dev/null 2>&1 && fatal "stop command failed"
SSH_PID="" # Already gone, so don't kill in cleanup

# Restart master with forwards on its command line using empty bind
# addresses. The mux client sends "" as "*"; the master must still match.
verbose "test $tid: cmd cancel forward from master command line"
start_mux_master -R :$P:localhost:$PORT -L :$((P + 1)):localhost:$PORT
sleep 1  # XXX remove once race fixed
${SSH} -F $OBJ/ssh_config -p$P otherhost true \
     || fail "connect to remote forwarded port failed"
${SSH} -F $OBJ/ssh_config -p$((P + 1)) otherhost true \
     || fail "connect to local forwarded port failed"
${SSH} -F $OBJ/ssh_config -S $CTL -Ocancel -R :$P:localhost:$PORT otherhost \
     || fail "cancel remote forward failed"
${SSH} -F $OBJ/ssh_config -p$P otherhost true \
     && fail "remote forward port still listening"
${SSH} -F $OBJ/ssh_config -S $CTL -Ocancel -L :$((P + 1)):localhost:$PORT \
     otherhost || fail "cancel local forward failed"
${SSH} -F $OBJ/ssh_config -p$((P + 1)) otherhost true \
     && fail "local forward port still listening"
${SSH} -F $OBJ/ssh_config -S $CTL -Oexit otherhost >>$TEST_REGRESS_LOGFILE 2>&1 \
    || fail "send exit command failed"
wait $SSH_PID
SSH_PID="" # Already gone, so don't kill in cleanup

# A forwarding that the master could not set up when it started must not be
# reported to mux clients as established.
verbose "test $tid: forward failed at master start"
# sshd is already listening on $PORT, so the master cannot bind it.
start_mux_master -L127.0.0.1:$PORT:127.0.0.1:$PORT
${SSH} -F $OBJ/ssh_config -S $CTL -Oforward \
    -L127.0.0.1:$PORT:127.0.0.1:$PORT otherhost >>$TEST_REGRESS_LOGFILE 2>&1 \
    && fail "failed local forward reported as established"
${SSH} -F $OBJ/ssh_config -S $CTL -oExitOnForwardFailure=yes \
    -L127.0.0.1:$PORT:127.0.0.1:$PORT otherhost true \
    >>$TEST_REGRESS_LOGFILE 2>&1 \
    && fail "session started despite failed local forward"
${SSH} -F $OBJ/ssh_config -S $CTL -Oexit otherhost >>$TEST_REGRESS_LOGFILE 2>&1 \
    || fail "send exit command failed"
wait $SSH_PID
SSH_PID="" # Already gone, so don't kill in cleanup

