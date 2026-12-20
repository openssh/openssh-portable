#	$OpenBSD: sftp-glob.sh,v 1.5 2026/12/12 11:47:03 djm Exp $
#	Placed in the Public Domain.

tid="sftp glob"

config_defined FILESYSTEM_NO_BACKSLASH && nobs="not supported on this platform"

sftp_ls() {
	target=$1
	errtag=$2
	expected=$3
	unexpected=$4
	skip=$5
	if test "x$skip" != "x" ; then
		verbose "$tid: $errtag (skipped: $skip)"
		return
	fi
	verbose "$tid: $errtag"
	printf "ls -l %s" "${target}" | \
		${SFTP} -b - -D ${SFTPSERVER} 2>/dev/null | \
		grep -v "^sftp>" > ${RESULTS}
	if [ $? -ne 0 ]; then
		fail "$errtag failed"
	fi
	if test "x$expected" != "x" ; then
	    if fgrep "$expected" ${RESULTS} >/dev/null 2>&1 ; then
		:
	    else
		fail "$expected missing from $errtag results"
	    fi
	fi
	if test "x$unexpected" != "x" && \
	   fgrep "$unexpected" ${RESULTS} >/dev/null 2>&1 ; then
		fail "$unexpected present in $errtag results"
	fi
	rm -f ${RESULTS}
}

BASE=${OBJ}/glob
RESULTS=${OBJ}/results
DIR=${BASE}/dir
DATA=${DIR}/file

GLOB1="${DIR}/g-wild*"
GLOB2="${DIR}/g-wildx"
QUOTE="${DIR}/g-quote\""
SLASH="${DIR}/g-sl\\ash"
ESLASH="${DIR}/g-slash\\"
QSLASH="${DIR}/g-qs\\\""
SPACE="${DIR}/g-q space"
BRACE="${DIR}/g-br{a,b}"
BRACEA="${DIR}/g-bra"
BRACEDIR="${BASE}/br{a,b}"

rm -rf ${BASE}
mkdir -p ${DIR}
touch "${DATA}" "${GLOB1}" "${GLOB2}" "${QUOTE}" "${SPACE}"
test "x$nobs" = "x" && touch "${QSLASH}" "${ESLASH}" "${SLASH}"
touch "${BRACE}" "${BRACEA}"
mkdir -p "${BRACEDIR}"
touch "${BRACEDIR}/g-cwd"

#       target                   message                expected     unexpected
sftp_ls "${DIR}/fil*"            "file glob"            "${DATA}"    ""
sftp_ls "${BASE}/d*"             "dir glob"             "`basename ${DATA}`" ""
sftp_ls "${DIR}/g-wild\"*\""     "quoted glob"          "g-wild*"    "g-wildx"
sftp_ls "${DIR}/g-wild\*"        "escaped glob"         "g-wild*"    "g-wildx"
sftp_ls "${DIR}/g-quote\\\""     "escaped quote"        "g-quote\""  ""
sftp_ls "\"${DIR}/g-quote\\\"\"" "quoted quote"         "g-quote\""  ""
sftp_ls "'${DIR}/g-quote\"'"     "single-quoted quote"  "g-quote\""  ""
sftp_ls "${DIR}/g-q\\ space"     "escaped space"        "g-q space"  ""
sftp_ls "'${DIR}/g-q space'"     "quoted space"         "g-q space"  ""
sftp_ls "${DIR}/g-sl\\\\ash"     "escaped slash"        "g-sl\\ash"  "" "$nobs"
sftp_ls "'${DIR}/g-sl\\\\ash'"   "quoted slash"         "g-sl\\ash"  "" "$nobs"
sftp_ls "${DIR}/g-slash\\\\"     "escaped slash at EOL" "g-slash\\"  "" "$nobs"
sftp_ls "'${DIR}/g-slash\\\\'"   "quoted slash at EOL"  "g-slash\\"  "" "$nobs"
sftp_ls "${DIR}/g-qs\\\\\\\""    "escaped slash+quote"  "g-qs\\\""   "" "$nobs"
sftp_ls "'${DIR}/g-qs\\\\\"'"    "quoted slash+quote"   "g-qs\\\""   "" "$nobs"
sftp_ls "${DIR}/g-br{a,b}"       "brace glob"           "g-bra"      "g-br{a,b}"
sftp_ls "'${DIR}/g-br{a,b}'"     "quoted brace"         "g-br{a,b}"  "g-bra"
sftp_ls "${DIR}/g-br\\{a,b\\}"   "escaped brace"        "g-br{a,b}"  "g-bra"
 
# Braces in the remote working directory must not be expanded either.
verbose "$tid: brace in cwd"
printf "cd \"%s\"\nls -l g-cwd\n" "${BRACEDIR}" | \
	${SFTP} -b - -D ${SFTPSERVER} 2>/dev/null | \
	grep -v "^sftp>" > ${RESULTS}
fgrep "g-cwd" ${RESULTS} >/dev/null 2>&1 || \
	fail "g-cwd missing from brace in cwd results"
rm -f ${RESULTS}
rm -rf ${BASE}

