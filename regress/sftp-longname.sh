#	$OpenBSD$
#	Placed in the Public Domain.

tid="sftp overlong remote filenames"

SERVER=$OBJ/sftp-longname-server.sh
REQLOG=$OBJ/sftp-longname.log
RESULTS=$OBJ/sftp-longname.out

# A name of 255 characters fits in d_name, one more does not on many systems.
FITS=`awk 'BEGIN { for (i = 0; i < 255; i++) printf "f" }'`
EDGE=e$FITS

# Filesystems don't have filenames as long as LONG, so use a minimal server.
# It lists two files in every directory and says that every path exists.
cat >$SERVER <<EOF
#!$TEST_SHELL
REQLOG=$REQLOG
FITS=$FITS
EDGE=$EDGE
EOF
cat >>$SERVER <<'EOF'
LC_ALL=C; export LC_ALL
# Read $1 bytes from stdin as space-separated decimal numbers.
bytes() {
	dd bs=1 count=$1 2>/dev/null | od -An -v -tu1 | tr -s '\n' ' '
}
# Print a number as four bytes.
u32() {
	printf "\\`printf %o $(($1 / 16777216 % 256))`"
	printf "\\`printf %o $(($1 / 65536 % 256))`"
	printf "\\`printf %o $(($1 / 256 % 256))`"
	printf "\\`printf %o $(($1 % 256))`"
}
str() { u32 ${#1}; printf "%s" "$1"; }
status() { u32 17; printf '\145'; u32 $id; u32 $1; u32 0; u32 0; }

LONG=longname`awk 'BEGIN { for (i = 0; i < 5000; i++) printf "x" }'`
listed=0
while :; do
	set -- `bytes 5`
	[ $# -eq 5 ] || exit 0
	len=$(($1 * 16777216 + $2 * 65536 + $3 * 256 + $4 - 1))
	type=$5
	set -- `bytes 4`
	id=$(($1 * 16777216 + $2 * 65536 + $3 * 256 + $4))
	len=$(($len - 4))
	req=""
	[ $len -gt 0 ] && req=`dd bs=1 count=$len 2>/dev/null | tr -cd a-z/`
	echo "$type $req" >>$REQLOG
	case $type in
	1)	# INIT: version 3, no extensions
		u32 5; printf '\002'; u32 3 ;;
	4)	# CLOSE
		status 0 ;;
	7|17)	# LSTAT, STAT: "/" is a directory, the rest regular files
		mode=33188
		[ "x$req" = "x/" ] && mode=16877
		u32 13; printf '\151'; u32 $id; u32 4; u32 $mode ;;
	11)	# OPENDIR
		listed=0
		case $req in
		/fits*)	name=$FITS ;;
		/edge*)	name=$EDGE ;;
		*)	name=$LONG ;;
		esac
		u32 10; printf '\146'; u32 $id; str h ;;
	12)	# READDIR
		if [ $listed -eq 1 ]; then
			status 1
			continue
		fi
		listed=1
		u32 $((9 + 12 + 5 + 12 + ${#name}))
		printf '\150'; u32 $id; u32 2
		str short; str ""; u32 0
		str $name; str ""; u32 0 ;;
	16)	# REALPATH
		u32 22; printf '\150'; u32 $id; u32 1; str /; str ""; u32 0 ;;
	*)	# everything else fails
		status 4 ;;
	esac
done
EOF
chmod a+x $SERVER

list() {
	rm -f $REQLOG
	echo "ls -1 $1" | ${SFTP} -b - -D $SERVER 2>&1 | \
	    grep -v '^sftp>' >$RESULTS
}

verbose "$tid: list directory"
list /
grep "^/*longnamex*$" $RESULTS >/dev/null || fail "long name not listed"

verbose "$tid: glob"
list "/*"
grep "^/short$" $RESULTS >/dev/null || fail "short name not found"
grep "^/longnamex*$" $RESULTS >/dev/null && fail "truncated name in results"
grep "longname" $REQLOG >/dev/null && fail "truncated name sent to server"
grep "Skipped 1 remote filename(s) that are too long" $RESULTS >/dev/null || \
	fail "no error for overlong name"

verbose "$tid: glob, all names fit"
list "/fits/*"
grep "^/fits/$FITS$" $RESULTS >/dev/null || fail "longest name not found"
grep "Skipped" $RESULTS >/dev/null && fail "error but all names fit"

verbose "$tid: glob, one character more"
list "/edge/*"
grep "^/edge/$EDGE$" $RESULTS >/dev/null || \
    grep "Skipped 1 remote filename(s) that are too long" $RESULTS >/dev/null || \
	fail "name neither listed in full nor skipped"

rm -f $SERVER $REQLOG $RESULTS
