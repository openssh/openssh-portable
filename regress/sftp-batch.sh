#	$OpenBSD: sftp-batch.sh,v 1.6 2026/12/18 05:34:42 djm Exp $
#	Placed in the Public Domain.

tid="sftp batchfile"

BATCH=${OBJ}/sftp.bb

rm -rf ${COPY} ${COPY}.1 ${COPY}.2 ${COPY}.dd ${BATCH}.*

cat << EOF > ${BATCH}.pass.1
	get $DATA $COPY
	put ${COPY} ${COPY}.1
	rm ${COPY}
	-put ${COPY} ${COPY}.2
EOF

cat << EOF > ${BATCH}.pass.2
	# This is a comment

	# That was a blank line
	ls
EOF

cat << EOF > ${BATCH}.fail.1
	get $DATA $COPY
	put ${COPY} ${COPY}.3
	rm ${COPY}.*
	# The next command should fail
	put ${COPY}.3 ${COPY}.4
EOF

cat << EOF > ${BATCH}.fail.2
	# The next command should fail
	jajajajaja
EOF

# Long comment (>2048 bytes, <8192 bytes) must not be split into two commands.
awk -v t="${COPY}.dd" 'BEGIN { printf "#"; for (i = 0; i < 2500; i++) printf "x"; printf "!touch %s\n", t }' \
	< /dev/null > ${BATCH}.pass.3

# Overlong line (>=8192 bytes) must fail in batch mode and not be split.
awk -v t="${COPY}.dd" 'BEGIN { printf "#"; for (i = 0; i < 8200; i++) printf "x"; printf "!touch %s\n", t }' \
	< /dev/null > ${BATCH}.fail.3

verbose "$tid: good commands"
${SFTP} -b ${BATCH}.pass.1 -D ${SFTPSERVER} >/dev/null 2>&1 \
	|| fail "good commands failed"

verbose "$tid: bad commands"
${SFTP} -b ${BATCH}.fail.1 -D ${SFTPSERVER} >/dev/null 2>&1 \
	&& fail "bad commands succeeded"

verbose "$tid: comments and blanks"
${SFTP} -b ${BATCH}.pass.2 -D ${SFTPSERVER} >/dev/null 2>&1 \
	|| fail "comments & blanks failed"

verbose "$tid: junk command"
${SFTP} -b ${BATCH}.fail.2 -D ${SFTPSERVER} >/dev/null 2>&1 \
	&& fail "junk command succeeded"

verbose "$tid: long comment line"
${SFTP} -b ${BATCH}.pass.3 -D ${SFTPSERVER} >/dev/null 2>&1 \
	|| fail "long comment line failed"
test -f ${COPY}.dd && fail "long comment line split into two commands"

verbose "$tid: overlong line"
${SFTP} -b ${BATCH}.fail.3 -D ${SFTPSERVER} >/dev/null 2>&1 \
	&& fail "overlong line succeeded"
test -f ${COPY}.dd && fail "overlong line split into two commands"

verbose "$tid: vertical tab and form feed after command"
printf 'pwd\n\013\n\014\n' > ${BATCH}.vt.1
${SFTP} -b ${BATCH}.vt.1 -D ${SFTPSERVER} >${BATCH}.vt.out 2>&1 \
	|| fail "vt/ff batch failed"
n_pwd=`grep -c '^Remote working directory:' ${BATCH}.vt.out`
test "x$n_pwd" = "x1" || fail "vt/ff re-executed pwd ($n_pwd times)"

verbose "$tid: no stale buffer tail read on vt after lls"
printf '@cd .       # NOENT_OOB_TAIL\n@lls\n@         \013\n' > ${BATCH}.vt.2
${SFTP} -b ${BATCH}.vt.2 -D ${SFTPSERVER} >${BATCH}.vt.out 2>&1 \
	|| fail "vt after lls batch failed"
if grep -q 'NOENT_OOB_TAIL' ${BATCH}.vt.out ; then
	fail "vt after lls read stale buffer tail past NUL"
fi

verbose "$tid: MAXARGS boundary (128 ok, 129 rejected)"
dots127=""
dots128=""
i=0
while [ $i -lt 127 ]; do
	dots127="$dots127 ."
	i=`expr $i + 1`
done
dots128="$dots127 ."
printf 'ls%s\n' "$dots127" > ${BATCH}.max128
printf 'ls%s\n' "$dots128" > ${BATCH}.max129
${SFTP} -b ${BATCH}.max128 -D ${SFTPSERVER} >/dev/null 2>&1 \
	|| fail "128 args rejected"
${SFTP} -b ${BATCH}.max129 -D ${SFTPSERVER} >${BATCH}.max129.out 2>&1 \
	&& fail "129 args accepted"
grep -q 'Too many arguments\.' ${BATCH}.max129.out \
	|| fail "129 args missing Too many arguments error"

rm -rf ${COPY} ${COPY}.1 ${COPY}.2 ${COPY}.dd ${BATCH}.*


