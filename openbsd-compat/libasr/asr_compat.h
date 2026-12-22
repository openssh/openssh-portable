/*
 * Copyright (c) 2018 Eric Faurot <eric@openbsd.org>
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */


#include <stdio.h>

/* source compat */
#define ASR_BUFSIZ	1024

#ifndef DEF_WEAK
#define DEF_WEAK(x)
#endif
#define __THREAD_NAME(x) __thread_name_ ## x

#ifndef __BEGIN_HIDDEN_DECLS
#define __BEGIN_HIDDEN_DECLS
#endif
#ifndef __END_HIDDEN_DECLS
#define __END_HIDDEN_DECLS
#endif

/*
 * unistd.h
 *
 * __pledge_open(2) is OpenBSD-only, and this libasr is never built there.
 */
#define __pledge_open open

/*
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

/*
 * sys/socket.h
 */
#ifndef SOCK_DNS
#define SOCK_DNS 0
#endif

#ifndef SA_LEN
# ifdef HAVE_STRUCT_SOCKADDR_SA_LEN
#  define SA_LEN(x)	((x)->sa_len)
# else
#  define SA_LEN(x)	((x)->sa_family == AF_INET6 ? \
			sizeof(struct sockaddr_in6) : \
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

/*
 * netdb.h
 */
#ifndef NETDB_SUCCESS
#define NETDB_SUCCESS 0
#endif

#ifndef NETDB_INTERNAL
#define NETDB_INTERNAL -1
#endif

#ifndef AI_ADDRCONFIG
#define AI_ADDRCONFIG 0
#endif

#ifndef AI_FQDN
#define AI_FQDN 0
#endif

#ifndef AI_MASK
#define AI_MASK \
    (AI_PASSIVE | AI_CANONNAME | AI_NUMERICHOST | AI_NUMERICSERV | AI_ADDRCONFIG | AI_FQDN)
#endif

#ifndef SCOPE_DELIMITER
#define SCOPE_DELIMITER '%'
#endif

#ifndef _PATH_HOSTS
#define _PATH_HOSTS "/etc/hosts"
#endif

#ifndef _PATH_NETWORKS
#define _PATH_NETWORKS "/etc/networks"
#endif

#ifndef EAI_BADHINTS
#define EAI_BADHINTS EAI_FAIL
#endif

#ifndef EAI_OVERFLOW
#define EAI_OVERFLOW EAI_FAIL
#endif

/*
 * arpa/nameserv.h
 */
#ifndef T_OPT
#define T_OPT 41
#endif

#ifndef	DNS_MESSAGEEXTFLAG_DO
#define	DNS_MESSAGEEXTFLAG_DO	0x8000U
#endif

#ifdef p_class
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
#endif

/*
 * netinet6/in6.h
 */
#ifndef IN6_IS_ADDR_MC_INTFACELOCAL
#define IN6_IS_ADDR_MC_INTFACELOCAL(x) IN6_IS_ADDR_MC_NODELOCAL(x)
#endif
