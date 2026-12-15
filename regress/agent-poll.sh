#	Placed in the Public Domain.

tid="agent poll event reset on backpressure"

ASOCK=${OBJ}/agent-poll.sock
SSH_AUTH_SOCK=/nonexistent
rm -f ${ASOCK}
>$OBJ/ssh-agent.log

trace "start agent"
eval `${SSHAGENT} ${EXTRA_AGENT_ARGS} -s -a ${ASOCK}` >$OBJ/ssh-agent.log 2>&1
r=$?
if [ $r -ne 0 ]; then
	fail "could not start ssh-agent: exit code $r"
else
	trace "exercise backpressure on queued replies"
	${OBJ}/agent-poll ${ASOCK} >>$OBJ/ssh-agent.log 2>&1
	r=$?
	if [ $r -ne 0 ]; then
		fail "agent-poll failed with exit code $r"
		${SSHAGENT} -k >/dev/null 2>&1
	else
		trace "verify agent still responds"
		${SSHADD} -l >/dev/null 2>&1
		r=$?
		if [ $r -ne 0 ]; then
			fail "ssh-add -l failed after backpressure: exit code $r"
		fi

		trace "kill agent"
		${SSHAGENT} -k >>$OBJ/ssh-agent.log 2>&1
		r=$?
		if [ $r -ne 0 ]; then
			fail "ssh-agent -k failed with exit code $r"
		fi
	fi
fi

rm -f ${ASOCK}
