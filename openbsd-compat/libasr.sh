#!/bin/sh
#	Placed in the Public Domain.
#
# Update OpenSSH's copy of libasr from portable OpenSMTPD.
# Usage: sh openbsd-compat/libasr.sh [branch | tag | commit]
#
# Requires git, perl and autoheader. Check the warnings about configure.ac
# and openbsd-compat/Makefile.in, review the diff and test with --with-asr
# before committing.

WANT_REVISION=master

set -eu
export LC_ALL=C
die() { echo "libasr.sh: $*" >&2; exit 1; }

test "$#" -le 1 || die "usage: $0 [branch | tag | commit]"
rev="${1:-$WANT_REVISION}"
case "$rev" in
''|-*)	die "invalid revision: $rev" ;;
esac
unset CDPATH
cd "$(dirname "$0")/.."
dst=openbsd-compat/libasr
test -f configure.ac || die "missing OpenSSH configure.ac"
test -f openbsd-compat/Makefile.in || die "missing openbsd-compat/Makefile.in"

tmp=$(mktemp -d "${TMPDIR:-/tmp}/libasr.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT
trap 'exit 1' HUP INT TERM
repo=$tmp/opensmtpd
compat=$repo/openbsd-compat
src=$repo/$dst
out=$tmp/libasr
mkdir "$out"

# Keep the history so that abbreviated commit IDs work too.
git clone -q --no-checkout https://github.com/opensmtpd/opensmtpd "$repo"
if git -C "$repo" show-ref --verify --quiet "refs/remotes/origin/$rev"; then
	rev=refs/remotes/origin/$rev
fi
commit=$(git -C "$repo" rev-parse --quiet --verify "$rev^{commit}") ||
    die "unknown OpenSMTPD revision: $rev"
git -C "$repo" checkout -q --detach "$commit"
echo "Importing libasr from OpenSMTPD $commit" >&2

# OpenSMTPD also carries libc replacements that are not part of the
# asynchronous resolver. Follow the subset built into smtpd.
perl -ne 's/#.*//; print "$1\n" while m{openbsd-compat/libasr/([-\w]+\.c)\b}g' \
    < "$repo/mk/smtpd/Makefile.am" > "$tmp/sources"
grep -qx 'asr\.c' "$tmp/sources" || die "cannot find smtpd's libasr sources"
cp "$src"/*.h "$out/"
while read -r f; do
	cp "$src/$f" "$out/"
done < "$tmp/sources"

# Check the object list independently of ordering and line wrapping.
sed 's|^|libasr/|; s/\.c$/.o/' "$tmp/sources" | sort -u > "$tmp/want"
perl -0777 -ne '
	s/\\[ \t]*\r?\n/ /g;
	s/#.*//mg;
	while (/^\s*LIBASR_OBJS\s*\+?=(.*)$/mg) {
		print "$_\n" for $1 =~ m{libasr/[-\w]+\.o\b}g;
	}
' openbsd-compat/Makefile.in | sort > "$tmp/have"
if ! cmp -s "$tmp/want" "$tmp/have"; then
	echo "libasr.sh: WARNING: update LIBASR_OBJS in openbsd-compat/Makefile.in" >&2
	comm -23 "$tmp/want" "$tmp/have" | sed 's/^/  add /' >&2
	comm -13 "$tmp/want" "$tmp/have" | sed 's/^/  remove /' >&2
fi

# Apply the OpenSSH changes in the temporary tree. A missing input or
# failed transformation must leave the existing import untouched.
edit() {
	file=$out/$1
	shift
	"$@" < "$file" > "$tmp/edited"
	test -s "$tmp/edited" || die "empty output for $file"
	mv "$tmp/edited" "$file"
}

# Use the matching deallocator, omit the libevent interface and fix
# diagnostics in the resolver and debug code.
edit asr.c perl -pe '
	s/\bfreeaddrinfo\(as->as\.ai\.aifirst\)/asr_freeaddrinfo(as->as.ai.aifirst)/;
	die "unexpected freeaddrinfo call\n" if /\bfreeaddrinfo\(/;
	s/, path\);/, _PATH_RESCONF);/ if /config file too long/;
	s/dname\[0\]/(size_t)dname[0]/g if /count = \(dname\[0\]/;
'
edit asr.h perl -0777 -pe '
	s{\n/\* from in event\.h \*/\nstruct event_asr [^;]+;\n}{};
	die "unexpected libevent declaration\n" if /event_asr_run/;
'
edit asr_debug.c perl -0777 -pe 's/};(?=\n\nconst char \*\n_asr_querystr)/}/'
edit asr_utils.c sed \
    's/offset - save_offset != rdlen/offset - save_offset != (size_t)rdlen/'
edit thread_private.h sed \
    '/^#define _THREAD_PRIVATE_DT/s/ (d)$/ ((void)(__THREAD_NAME(a)), (void)(c), (d))/'
edit res_search_async.c sed '/Otherwise, we are done\./a\
		/* FALLTHROUGH */
'
edit gethostnamadr_async.c perl -0777 -pe '
	s/if \((hostent_set_cname\([^\n]+\)) == -1\)\n\s*;/(void)$1;/g;
'

# Some older revisions still use str to construct the loopback addresses.
# Reset f before each attempt to open the hosts file.
edit getaddrinfo_async.c perl -0777 -pe '
	s/^\tconst char\s+\*str;\n//m unless /\bstr\s*=/;
	s/\.sin_addr = htonl/.sin_addr.s_addr = htonl/g;
	s/^(\t+)fd = __pledge_open\(_PATH_HOSTS/$1f = NULL;\n$&/m;
	s/^(addrconfig_setup\(struct asr_query \*as\)\n\{)\n(.*?)^\}/$1
#ifdef HAVE_GETIFADDRS
$2#else
	(void)as;
	return (0);
#endif
}/ms or die "cannot find addrconfig_setup\n";
'

# Only declare the service lookup variables when we can use them.
edit getnameinfo_async.c perl -0777 -pe '
	s/^(\tstruct servent\s+s;)$/#ifdef HAVE_GETSERVBYPORT_R_4_ARGS
$1
	size_t			 n;
#endif/m;
	s/ n, buflen =/ buflen =/;
	s/(n = strlcpy\(buf, s\.s_name, buflen\);)\n#else\n\t\tr = -1;/$1/;
	s/(\t\tif \(r == 0\) \{\s+if \(n >= buflen\).*?\n\t\t\})/#ifdef HAVE_GETSERVBYPORT_R_4_ARGS
$1
#endif/s or die "cannot find service name length check\n";
'

# Supply our own resolver compatibility functions under private names.
# Pull in only res_hnok and fgetln from the rest of openbsd-compat.
edit asr_compat.c sed -e "1a\\
/* Imported from OpenSMTPD revision $commit */" \
    -e '/^#include "asr_compat.h"/i\
#include <errno.h>\
#include <stdio.h>\
#include <stdlib.h>\

'   -e '/HAVE___P_CLASS/d' -e '/HAVE___P_TYPE/d' -e 's/^__p_/_asr_p_/' \
    -e 's/^};$/}/'
(
	echo
	perl -0777 -pe '
		s{^/\*.*?OpenBSD: res_comp\.c,.*?\*/\n\n}{};
		s/^#include "includes\.h"\n\n//m;
		s/^#define.*(?:bslashchar|asterchar|domainchar).*\n//mg;
		s/^#if 0\n.*//ms;
		s/[ \t]+$//mg;
		s/^res_hnok\(/_asr_res_hnok(/m or die "missing res_hnok\n";
	' < "$compat/res_hnok.c"
	echo '#ifndef HAVE_FGETLN'
	perl -0777 -pe '
		s/\n#include "includes\.h".*?\nchar \*\nfgetln\(/\nchar *\n_asr_fgetln(/s
		    or die "missing fgetln\n";
		s/\n+\z/\n/;
	' < "$compat/fgetln.c"
	echo '#endif /* !HAVE_FGETLN */'
) >> "$out/asr_compat.c"

edit asr_compat.h perl -0777 -pe '
s|/\* source compat \*/|#include <stdio.h>\n\n$&|;
s/^#define DEF_WEAK\(x\)$/#ifndef DEF_WEAK\n$&\n#endif/m;
s|/\*\n \* sys/socket\.h|/*
 * fcntl.h / stdlib / resolv
 */
#ifndef O_CLOEXEC
#define O_CLOEXEC 0
#endif

#ifndef _PATH_RESCONF
#define _PATH_RESCONF "/etc/resolv.conf"
#endif

#ifndef MAXDNAME
#define MAXDNAME 1025
#endif

$&| or die "cannot find socket compatibility definitions\n";

s|/\*\n \* netdb\.h|#ifndef SA_LEN
# ifdef HAVE_STRUCT_SOCKADDR_SA_LEN
#  define SA_LEN(x)	((x)->sa_len)
# else
#  define SA_LEN(x)	((x)->sa_family == AF_INET6 ? \\
			sizeof(struct sockaddr_in6) : \\
			sizeof(struct sockaddr_in))
# endif
#endif

#ifndef SS_LEN
# ifdef HAVE_STRUCT_SOCKADDR_STORAGE_SS_LEN
#  define SS_LEN(x)	((x)->ss_len)
# else
#  define SS_LEN(x)	SA_LEN((struct sockaddr *)(x))
# endif
#endif

$&| or die "cannot find netdb compatibility definitions\n";

s/#ifndef AI_FQDN/#ifndef AI_ADDRCONFIG\n#define AI_ADDRCONFIG 0\n#endif\n\n$&/;
s/#define AI_FQDN AI_CANONNAME/#define AI_FQDN 0/;
s/#ifndef EAI_BADHINTS.*?#endif/$&

#ifndef EAI_OVERFLOW
#define EAI_OVERFLOW EAI_FAIL
#endif/s;
s/#ifndef HAVE___P_CLASS\n.*\n#endif\n\n#ifndef HAVE___P_TYPE\n.*\n#endif/#ifdef p_class
#undef p_class
#endif
#ifdef __p_class
#undef __p_class
#endif
#define __p_class _asr_p_class
const char *_asr_p_class(int);

#ifdef p_type
#undef p_type
#endif
#ifdef __p_type
#undef __p_type
#endif
#define __p_type _asr_p_type
const char *_asr_p_type(int);

#ifdef res_hnok
#undef res_hnok
#endif
#define res_hnok _asr_res_hnok
int _asr_res_hnok(const char *);

#ifdef res_randomid
#undef res_randomid
#endif
#define res_randomid() ((uint16_t)arc4random())

#ifndef HAVE_FGETLN
#define fgetln _asr_fgetln
char *_asr_fgetln(FILE *, size_t *);
#endif/ or die "cannot find resolver compatibility declarations\n";
'

# Inspect the template produced from configure.ac on a clean checkout.
# The optional reentrant services database APIs are unused in OpenSSH.
cp configure.ac "$tmp/"
cat m4/*.m4 > "$tmp/aclocal.m4"
(cd "$tmp" && autoheader)
sed -n 's/^#undef \(HAVE_[A-Z0-9_]*\)$/\1/p' "$tmp/config.h.in" |
    sort -u > "$tmp/defined"
perl -ne 'print "$1\n" while /\b(HAVE_[A-Z0-9_]+)\b/g' "$out"/*.[ch] |
    grep -Ev '^HAVE_(ENDSERVENT_R|GETSERVBY(NAME|PORT)_R_4_ARGS|STRUCT_SERVENT_DATA)$' |
    sort -u > "$tmp/used"
comm -23 "$tmp/used" "$tmp/defined" > "$tmp/missing"
if test -s "$tmp/missing"; then
	echo "libasr.sh: WARNING: check configure.ac for missing feature tests" >&2
	cat "$tmp/missing" >&2
fi

# Check for local edits before replacing any files. Leave build products
# alone and report obsolete sources for review.
mkdir -p "$dst"
for f in "$dst"/*.[ch]; do
	test -f "$f" || continue
	new=$out/${f##*/}
	if ! test -f "$new"; then
		echo "libasr.sh: WARNING: $f no longer imported" >&2
	elif test -e .git && ! cmp -s "$new" "$f"; then
		status=$(git status --porcelain -- "$f")
		test -z "$status" || die "$f has uncommitted changes"
	fi
done
for f in "$out"/*.[ch]; do
	target=$dst/${f##*/}
	cmp -s "$f" "$target" || mv "$f" "$target"
done
