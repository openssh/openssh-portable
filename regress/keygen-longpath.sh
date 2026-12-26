#	$OpenBSD$
#	Placed in the Public Domain.

tid="ssh-keygen long filenames at prompt"

DIR=$OBJ/keygen-longpath
rm -rf $DIR
mkdir -p $DIR
# Symbolic links count for PATH_MAX too when they are expanded.
DIR=`cd $DIR && pwd -P`

# Print a name in $DIR that is padded with 'x' to $1 characters.
pad_path() {
	echo "$DIR" | awk -v want=$1 '{
		p = $0 "/"; n = 0
		while (length(p) < want) {
			if (n == 100 && length(p) < want - 1) {
				p = p "/"
				n = 0
			} else {
				p = p "x"
				n++
			}
		}
		print p
	}'
}

list_key() {
	echo "$1" | ${SSHKEYGEN} -l 2>&1
}

# ssh-keygen reads the name into a 1024 byte buffer. Put a key where a longer
# name would end if it was truncated.
CUT=`pad_path 1023`
FITS=`pad_path 1022`
mkdir -p "`dirname $CUT`" || fatal "mkdir failed"
${SSHKEYGEN} -q -t ed25519 -N '' -C testkey -f $DIR/key || \
	fatal "ssh-keygen failed"
cp $DIR/key "$FITS" || fatal "cp failed"
cp $DIR/key "$CUT" || fatal "cp failed"

verbose "$tid: name that fits"
list_key "$FITS" | grep " testkey (ED25519)" >/dev/null || \
	fail "did not read key from 1022 character filename"

for f in "$CUT.long" "`pad_path 20000`"; do
	verbose "$tid: name of ${#f} characters"
	list_key "$f" >$DIR/out
	grep " testkey (ED25519)" $DIR/out >/dev/null && \
		fail "read key from a truncated filename"
	grep "Identity filename too long" $DIR/out >/dev/null || \
		fail "no error for overlong filename"
done

rm -rf $DIR
