#	$OpenBSD$
#	Placed in the Public Domain.

tid="overlong public key filenames"

max=`getconf PATH_MAX / 2>/dev/null`
case "$max" in
''|*[!0-9]*)	skip "cannot find PATH_MAX" ;;
esac

# Symbolic links count for PATH_MAX too when they are expanded.
DIR=`cd $OBJ && pwd -P`/longpath
COPY=$OBJ/longpath-key
rm -rf $DIR
# Make a directory that leaves between 40 and 120 characters for the filename.
long=$DIR
d=dddddddddddddddddddd
while [ ${#long} -lt $(($max - 120)) ]; do
	long=$long/$d$d$d$d
done
mkdir -p $long || fatal "mkdir failed"
trap "rm -rf $DIR $COPY" EXIT

# Print a filename that makes a path of $1 characters.
name() {
	n=k
	while [ $((${#long} + 1 + ${#n})) -lt $1 ]; do
		n=${n}k
	done
	echo $n
}

# The path includes a trailing NUL, so max - 5 is the longest one that has
# space for ".pub".
key=$long/`name $(($max - 5))`
trace "generate key, path of ${#key} characters"
${SSHKEYGEN} -q -t ed25519 -N '' -C old -f $key || fail "keygen failed"
${SSHKEYGEN} -y -f $key >/dev/null || fail "bad private key"
${SSHKEYGEN} -q -c -C new -f $key >/dev/null || fail "change comment failed"
${SSHKEYGEN} -l -f $key.pub | grep new >/dev/null || fail "bad public key"
cp $key $COPY
rm -f $key $key.pub

for x in 4 3 2 1; do
	key=$long/`name $(($max - $x))`
	trace "generate key, path of ${#key} characters"
	${SSHKEYGEN} -q -t ed25519 -N '' -f $key >/dev/null 2>&1 && \
		fail "keygen succeeded, path of ${#key} characters"
	test -z "`ls $long`" || fail "keygen left files: `ls $long`"
	rm -f $long/*

	trace "change comment, path of ${#key} characters"
	cp $COPY $key
	${SSHKEYGEN} -q -c -C newer -f $key >/dev/null 2>&1 && \
		fail "change comment succeeded, path of ${#key} characters"
	cmp $COPY $key || fail "private key was changed"
	test `ls $long | wc -l` -eq 1 || \
		fail "change comment left files: `ls $long`"
	rm -f $long/*
done
