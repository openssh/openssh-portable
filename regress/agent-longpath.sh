#	$OpenBSD$
#	Placed in the Public Domain.

tid="overlong agent socket paths"

make_tmpdir
SOCK="${SSH_REGRESS_TMP}/a"
MINLEN=${#SOCK}

# The size of sun_path differs between platforms, so look for the longest
# path that ssh-agent will listen on.
while [ ${#SOCK} -lt 120 ]; do
	SOCK="${SOCK}a"
done
SSH_AGENT_PID=""
while [ ${#SOCK} -ge $MINLEN ]; do
	eval `${SSHAGENT} ${EXTRA_AGENT_ARGS} -s -a $SOCK 2>/dev/null` \
	    >/dev/null
	test -z "$SSH_AGENT_PID" || break
	SOCK="${SOCK%?}"
done
test -z "$SSH_AGENT_PID" && fatal "could not start ssh-agent"
trap "kill $SSH_AGENT_PID" EXIT
test ${#SOCK} -lt 120 || skip "sun_path is too big on this platform"

trace "longest path, ${#SOCK} characters"
SSH_AUTH_SOCK=$SOCK ${SSHADD} -l >/dev/null 2>&1
r=$?
test $r -eq 1 || fail "ssh-add -l at longest path: exit code $r, expected 1"

for suffix in b bb /b; do
	trace "overlong path, suffix $suffix"
	SSH_AUTH_SOCK=$SOCK$suffix ${SSHADD} -l >/dev/null 2>&1
	r=$?
	test $r -eq 2 || \
		fail "ssh-add -l at overlong path: exit code $r, expected 2"
done
