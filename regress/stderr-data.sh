#	$OpenBSD: stderr-data.sh,v 1.5 2017/04/30 23:34:55 djm Exp $
#	Placed in the Public Domain.

tid="stderr data transfer"

for n in '' -n; do
	verbose "test $tid: ($n)"
	${SSH} $n -F $OBJ/ssh_proxy otherhost exec \
	    sh -c \'"exec > /dev/null; sleep 3; cat ${DATA} 1>&2 $s"\' \
		2> ${COPY}
	r=$?
	if [ $r -ne 0 ]; then
		fail "ssh failed with exit code $r"
	fi
	cmp ${DATA} ${COPY}	|| fail "stderr corrupt"
	rm -f ${COPY}

	${SSH} $n -F $OBJ/ssh_proxy otherhost exec \
	    sh -c \'"echo a; exec > /dev/null; sleep 3; cat ${DATA} 1>&2 $s"\' \
		> /dev/null 2> ${COPY}
	r=$?
	if [ $r -ne 0 ]; then
		fail "ssh failed with exit code $r"
	fi
	cmp ${DATA} ${COPY}	|| fail "stderr corrupt"
	rm -f ${COPY}
done

# If the client can no longer write to its stderr, extended data that it
# discards must still be returned to the peer as window, otherwise stdout
# stalls behind it once the channel window is used up.
verbose "test $tid: stderr closed"
dd if=/dev/zero of=$OBJ/stderr-big bs=1024 count=4096 >/dev/null 2>&1
rm -f ${COPY} $OBJ/stderr-pid
( sh -c "echo \$\$ > $OBJ/stderr-pid; exec ${SSH} -F $OBJ/ssh_proxy \
    otherhost \"cat $OBJ/stderr-big 1>&2; echo done\"" 2>&1 >${COPY} | \
    true ) &
n=60
while test "$n" -gt 0 && ! grep done ${COPY} >/dev/null 2>&1; do
	sleep 1
	n=`expr $n - 1`
done
if ! grep done ${COPY} >/dev/null 2>&1; then
	fail "stdout stalled after stderr closed"
	kill `cat $OBJ/stderr-pid` >/dev/null 2>&1
fi
wait
rm -f ${COPY} $OBJ/stderr-big $OBJ/stderr-pid
