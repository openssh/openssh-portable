/* $OpenBSD: ssh-keyscan.c,v 1.181 2026/12/22 12:44:38 markus Exp $ */
/*
 * Copyright 1995, 1996 by David Mazieres <dm@lcs.mit.edu>.
 *
 * Modification and redistribution in source and binary forms is
 * permitted provided that due credit is given to the author and the
 * OpenBSD project by leaving this copyright notice intact.
 */

#include "includes.h"
 
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/queue.h>
#include <sys/time.h>
#include <sys/resource.h>

#include <netinet/in.h>
#include <arpa/inet.h>

#ifdef WITH_OPENSSL
#include <openssl/bn.h>
#endif

#include <errno.h>
#include <limits.h>
#include <netdb.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <poll.h>
#include <signal.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "xmalloc.h"
#include "ssh.h"
#include "sshbuf.h"
#include "sshkey.h"
#include "cipher.h"
#include "digest.h"
#include "kex.h"
#include "compat.h"
#include "myproposal.h"
#include "packet.h"
#include "dispatch.h"
#include "log.h"
#include "atomicio.h"
#include "misc.h"
#include "hostfile.h"
#include "ssherr.h"
#include "ssh_api.h"
#include "dns.h"
#include "addr.h"
#include "utf8.h"

/* Flag indicating whether IPv4 or IPv6.  This can be set on the command line.
   Default value is AF_UNSPEC means both IPv4 and IPv6. */
int IPv4or6 = AF_UNSPEC;

int ssh_port = SSH_DEFAULT_PORT;

#define KT_RSA		(1)
#define KT_ECDSA	(1<<1)
#define KT_ED25519	(1<<2)
#define KT_ECDSA_SK	(1<<4)
#define KT_ED25519_SK	(1<<5)
#define KT_MLDSA44_ED25519 (1<<6)
#define KT_MLDSA87_P384 (1<<7)
#define KT_ECDSA_P384_SK (1<<8)

#define KT_MIN		KT_RSA
#define KT_MAX		KT_ECDSA_P384_SK

int get_cert = 0;
int get_keytypes = KT_RSA|KT_ECDSA|KT_ED25519|KT_ECDSA_SK|KT_ED25519_SK|KT_MLDSA44_ED25519|KT_MLDSA87_P384|KT_ECDSA_P384_SK;

int hash_hosts = 0;		/* Hash hostname on output */

int print_sshfp = 0;		/* Print SSHFP records instead of known_hosts */

int print_json = 0;		/* Print JSON records instead of known_hosts */

int found_one = 0;		/* Successfully found a key */

int hashalg = -1;		/* Hash for SSHFP records or -1 for all */

int quiet = 0;			/* Don't print key comment lines */

#define MAXMAXFD 256

/* The number of seconds after which to give up on a TCP connection */
int timeout = 5;

int maxfd;
#define MAXCON (maxfd - 10)

extern char *__progname;
struct pollfd *read_wait;
int ncon;

/*
 * Keep a connection structure for each file descriptor.  The state
 * associated with file descriptor n is held in fdcon[n].
 */
typedef struct Connection {
	u_char c_status;	/* State of connection on this file desc. */
#define CS_UNUSED 0		/* File descriptor unused */
#define CS_CON 1		/* Waiting to connect/read greeting */
#define CS_KEX 2		/* Key exchange in progress */
	int c_fd;		/* Quick lookup: c->c_fd == c - fdcon */
	int c_keytype;		/* Only one of KT_* */
	sig_atomic_t c_done;	/* SSH2 done */
	char *c_namebase;	/* Address to free for c_name and c_namelist */
	char *c_name;		/* Hostname of connection for errors */
	char *c_namelist;	/* Pointer to other possible addresses */
	char *c_output_name;	/* Hostname of connection for output */
	struct ssh *c_ssh;	/* SSH-connection */
	char c_banner[256];	/* Partial server greeting */
	size_t c_banner_len;	/* Length of partial server greeting */
	int c_banner_sent;	/* Client greeting has been sent */
	struct timespec c_ts;	/* Time at which connection gets aborted */
	TAILQ_ENTRY(Connection) c_link;	/* List of connections in timeout order. */
} con;

TAILQ_HEAD(conlist, Connection) tq;	/* Timeout Queue */
con *fdcon;

static void keyprint(con *c, struct sshkey *key);

static int
fdlim_get(int hard)
{
#if defined(HAVE_GETRLIMIT) && defined(RLIMIT_NOFILE)
	struct rlimit rlfd;
	rlim_t lim;

	if (getrlimit(RLIMIT_NOFILE, &rlfd) == -1)
		return -1;
	lim = hard ? rlfd.rlim_max : rlfd.rlim_cur;
	if (lim <= 0)
		return -1;
	if (lim == RLIM_INFINITY)
		lim = SSH_SYSFDMAX;
	if (lim >= INT_MAX)
		lim = INT_MAX;
	return lim;
#else
	return (SSH_SYSFDMAX <= 0) ? -1 :
	    ((SSH_SYSFDMAX >= INT_MAX) ? INT_MAX : SSH_SYSFDMAX);
#endif
}

static int
fdlim_set(int lim)
{
#if defined(HAVE_SETRLIMIT) && defined(RLIMIT_NOFILE)
	struct rlimit rlfd;
#endif

	if (lim <= 0)
		return (-1);
#if defined(HAVE_SETRLIMIT) && defined(RLIMIT_NOFILE)
	if (getrlimit(RLIMIT_NOFILE, &rlfd) == -1)
		return (-1);
	rlfd.rlim_cur = lim;
	if (setrlimit(RLIMIT_NOFILE, &rlfd) == -1)
		return (-1);
#elif defined (HAVE_SETDTABLESIZE)
	setdtablesize(lim);
#endif
	return (0);
}

/*
 * This is an strsep function that returns a null field for adjacent
 * separators.  This is the same as the 4.4BSD strsep, but different from the
 * one in the GNU libc.
 */
static char *
xstrsep(char **str, const char *delim)
{
	char *s, *e;

	if (!**str)
		return (NULL);

	s = *str;
	e = s + strcspn(s, delim);

	if (*e != '\0')
		*e++ = '\0';
	*str = e;

	return (s);
}

/*
 * Get the next non-null token (like GNU strsep).  Strsep() will return a
 * null token for two adjacent separators, so we may have to loop.
 */
static char *
strnnsep(char **stringp, char *delim)
{
	char *tok;

	do {
		tok = xstrsep(stringp, delim);
	} while (tok && *tok == '\0');
	return (tok);
}


/*
 * Decode one UTF-8 sequence from the NUL-terminated string at p. Returns the
 * number of bytes consumed. Anything that is not well-formed UTF-8 (stray
 * or missing continuation bytes, overlong forms, surrogates, values beyond
 * U+10FFFF) consumes a single byte and yields U+FFFD.
 */
static size_t
json_utf8(const u_char *p, uint32_t *cpp)
{
	uint32_t cp, min;
	size_t i, len;

	*cpp = 0xfffd;
	if (p[0] < 0x80) {
		*cpp = p[0];
		return 1;
	} else if ((p[0] & 0xe0) == 0xc0) {
		len = 2;
		min = 0x80;
		cp = p[0] & 0x1f;
	} else if ((p[0] & 0xf0) == 0xe0) {
		len = 3;
		min = 0x800;
		cp = p[0] & 0x0f;
	} else if ((p[0] & 0xf8) == 0xf0) {
		len = 4;
		min = 0x10000;
		cp = p[0] & 0x07;
	} else
		return 1;
	for (i = 1; i < len; i++) {
		/* also stops at the terminating NUL */
		if ((p[i] & 0xc0) != 0x80)
			return 1;
		cp = (cp << 6) | (p[i] & 0x3f);
	}
	if (cp < min || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff))
		return 1;
	*cpp = cp;
	return len;
}

/*
 * Write a JSON string. The input is interpreted as UTF-8 and everything
 * but printable ASCII is written as \uXXXX escapes, so the output is
 * plain ASCII and safe to show on a terminal.
 */
static void
json_string(FILE *f, const char *s)
{
	const u_char *p;
	uint32_t cp;

	fputc('"', f);
	for (p = (const u_char *)s; *p != '\0'; ) {
		p += json_utf8(p, &cp);
		if (cp == '"' || cp == '\\')
			fprintf(f, "\\%c", (int)cp);
		else if (cp >= 0x20 && cp < 0x7f)
			fputc((int)cp, f);
		else if (cp < 0x10000)
			fprintf(f, "\\u%04x", (u_int)cp);
		else {
			/* UTF-16 surrogate pair */
			cp -= 0x10000;
			fprintf(f, "\\u%04x\\u%04x",
			    (u_int)(0xd800 + (cp >> 10)),
			    (u_int)(0xdc00 + (cp & 0x3ff)));
		}
	}
	fputc('"', f);
}

/* Write a comma-separated algorithm list as a JSON array of strings. */
static void
json_namelist(FILE *f, const char *list)
{
	char *cp, *olist, *name;
	int first = 1;

	fputc('[', f);
	olist = cp = xstrdup(list);
	while ((name = strsep(&cp, ",")) != NULL) {
		if (*name == '\0')
			continue;
		if (!first)
			fputc(',', f);
		json_string(f, name);
		first = 0;
	}
	free(olist);
	fputc(']', f);
}

static void
json_member(FILE *f, const char *name, const char *value, int more)
{
	json_string(f, name);
	fputc(':', f);
	if (value == NULL)
		fputs("null", f);
	else
		json_string(f, value);
	if (more)
		fputc(',', f);
}

/*
 * Print a certificate validity bound as UTC timestamp; null only if
 * unbounded. Times beyond what time_t can represent are clamped.
 */
static void
json_time(FILE *f, const char *name, uint64_t t, uint64_t unbounded)
{
	time_t tt = t > SSH_TIME_T_MAX ? SSH_TIME_T_MAX : (time_t)t;
	struct tm tm;
	char buf[32];

	json_string(f, name);
	fputc(':', f);
	if (t == unbounded)
		fputs("null", f);
	else if (gmtime_r(&tt, &tm) == NULL ||
	    strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &tm) == 0)
		json_string(f, "UNKNOWN-TIME"); /* as format_absolute_time() */
	else
		json_string(f, buf);
	fputc(',', f);
}

/* Certificate details: serial, key ID, principals, validity and the CA */
static void
json_cert(FILE *f, const struct sshkey *key)
{
	const struct sshkey_cert *cert = key->cert;
	char *fp = NULL, *b64 = NULL;
	u_int i;
	int r;

	if (cert == NULL || cert->signature_key == NULL)
		return;
	if ((fp = sshkey_fingerprint(cert->signature_key, SSH_DIGEST_SHA256,
	    SSH_FP_DEFAULT)) == NULL)
		fatal_f("sshkey_fingerprint failed");
	if ((r = sshkey_to_base64(cert->signature_key, &b64)) != 0)
		fatal_fr(r, "sshkey_to_base64");

	fputs(",\"certificate\":{", f);
	/* a string: 64 bit values don't survive most JSON number parsers */
	fprintf(f, "\"serial\":\"%llu\",", (unsigned long long)cert->serial);
	json_member(f, "key_id", cert->key_id, 1);
	fputs("\"principals\":[", f);
	for (i = 0; i < cert->nprincipals; i++) {
		if (i != 0)
			fputc(',', f);
		json_string(f, cert->principals[i]);
	}
	fputs("],", f);
	json_time(f, "valid_after", cert->valid_after, 0);
	json_time(f, "valid_before", cert->valid_before, UINT64_MAX);
	json_member(f, "signature_type", cert->signature_type, 1);
	fputs("\"ca\":{", f);
	json_member(f, "type", sshkey_ssh_name(cert->signature_key), 1);
	fprintf(f, "\"bits\":%u,", sshkey_size(cert->signature_key));
	json_member(f, "fingerprint", fp, 1);
	json_member(f, "key", b64, 0);
	fputs("}}", f);

	free(fp);
	free(b64);
}

/*
 * Print one JSON object per connection: the server's banner, the algorithm
 * lists from its KEXINIT, what was negotiated with our proposal and the
 * host key that it presented.
 */
static void
json_print(con *c, struct ssh *ssh, struct sshkey *key)
{
	static const char * const names[PROPOSAL_MAX] = {
		"kex_algs", "server_host_key_algs",
		"enc_algs_ctos", "enc_algs_stoc",
		"mac_algs_ctos", "mac_algs_stoc",
		"comp_algs_ctos", "comp_algs_stoc",
		"lang_ctos", "lang_stoc"
	};
	struct kex *kex = ssh->kex;
	struct newkeys *nk_out, *nk_in;
	char **prop = NULL, *banner, *fp = NULL, *b64 = NULL;
	int r, first_kex_follows = 0;
	u_int i;
	FILE *f = stdout;

	if (key == NULL || kex == NULL || kex->peer == NULL)
		return;
	if ((r = kex_buf2prop(kex->peer, &first_kex_follows, &prop)) != 0) {
		error_r(r, "%s: parse KEXINIT", c->c_name);
		return;
	}
	if ((fp = sshkey_fingerprint(key, SSH_DIGEST_SHA256,
	    SSH_FP_DEFAULT)) == NULL)
		fatal_f("sshkey_fingerprint failed");
	if ((r = sshkey_to_base64(key, &b64)) != 0)
		fatal_fr(r, "sshkey_to_base64");
	banner = xstrdup(c->c_banner);
	banner[strcspn(banner, "\r\n")] = '\0';
	found_one = 1;

	fputc('{', f);
	json_member(f, "host",
	    c->c_output_name ? c->c_output_name : c->c_name, 1);
	fprintf(f, "\"port\":%d,", ssh_port);
	json_member(f, "banner", banner, 1);

	fputs("\"kexinit\":{", f);
	for (i = 0; i < PROPOSAL_MAX; i++) {
		json_string(f, names[i]);
		fputc(':', f);
		json_namelist(f, prop[i]);
		fputc(',', f);
	}
	fprintf(f, "\"first_kex_follows\":%s},",
	    first_kex_follows ? "true" : "false");

	nk_out = kex->newkeys[MODE_OUT];
	nk_in = kex->newkeys[MODE_IN];
	fputs("\"negotiated\":{", f);
	json_member(f, "kex_alg", kex->name, 1);
	json_member(f, "server_host_key_alg", kex->hostkey_alg, 1);
	json_member(f, "enc_alg_ctos", nk_out ? nk_out->enc.name : NULL, 1);
	json_member(f, "enc_alg_stoc", nk_in ? nk_in->enc.name : NULL, 1);
	json_member(f, "mac_alg_ctos", nk_out ? nk_out->mac.name : NULL, 1);
	json_member(f, "mac_alg_stoc", nk_in ? nk_in->mac.name : NULL, 1);
	json_member(f, "comp_alg_ctos", nk_out ? nk_out->comp.name : NULL, 1);
	json_member(f, "comp_alg_stoc", nk_in ? nk_in->comp.name : NULL, 0);
	fputs("},", f);

	fputs("\"hostkey\":{", f);
	json_member(f, "type", sshkey_ssh_name(key), 1);
	fprintf(f, "\"bits\":%u,", sshkey_size(key));
	fprintf(f, "\"cert\":%s,", sshkey_is_cert(key) ? "true" : "false");
	json_member(f, "fingerprint", fp, 1);
	json_member(f, "key", b64, 0);
	if (sshkey_is_cert(key))
		json_cert(f, key);
	fputs("}}\n", f);

	free(banner);
	free(fp);
	free(b64);
	kex_prop_free(prop);
}

static int
key_print_wrapper(struct sshkey *hostkey, struct ssh *ssh)
{
	con *c;

	if ((c = ssh_get_app_data(ssh)) != NULL) {
		if (print_json)
			json_print(c, ssh, hostkey);
		else
			keyprint(c, hostkey);
	}
	/* always abort key exchange */
	return -1;
}

static int
ssh2_capable(int remote_major, int remote_minor)
{
	switch (remote_major) {
	case 1:
		if (remote_minor == 99)
			return 1;
		break;
	case 2:
		return 1;
	default:
		break;
	}
	return 0;
}

static void
keygrab_ssh2(con *c)
{
	char *myproposal[PROPOSAL_MAX] = { KEX_CLIENT };
	int r;

	switch (c->c_keytype) {
	case KT_RSA:
		myproposal[PROPOSAL_SERVER_HOST_KEY_ALGS] = get_cert ?
		    "rsa-sha2-512-cert-v01@openssh.com,"
		    "rsa-sha2-256-cert-v01@openssh.com,"
		    "ssh-rsa-cert-v01@openssh.com" :
		    "rsa-sha2-512,"
		    "rsa-sha2-256,"
		    "ssh-rsa";
		break;
	case KT_ED25519:
		myproposal[PROPOSAL_SERVER_HOST_KEY_ALGS] = get_cert ?
		    "ssh-ed25519-cert-v01@openssh.com" : "ssh-ed25519";
		break;
	case KT_ECDSA:
		myproposal[PROPOSAL_SERVER_HOST_KEY_ALGS] = get_cert ?
		    "ecdsa-sha2-nistp256-cert-v01@openssh.com,"
		    "ecdsa-sha2-nistp384-cert-v01@openssh.com,"
		    "ecdsa-sha2-nistp521-cert-v01@openssh.com" :
		    "ecdsa-sha2-nistp256,"
		    "ecdsa-sha2-nistp384,"
		    "ecdsa-sha2-nistp521";
		break;
	case KT_MLDSA44_ED25519:
		myproposal[PROPOSAL_SERVER_HOST_KEY_ALGS] = get_cert ?
		    "ssh-mldsa44-ed25519-cert" :
		    "ssh-mldsa44-ed25519";
		break;
	case KT_MLDSA87_P384:
		myproposal[PROPOSAL_SERVER_HOST_KEY_ALGS] = get_cert ?
		    "ssh-mldsa87-p384-cert" :
		    "ssh-mldsa87-p384";
		break;
	case KT_ECDSA_SK:
		myproposal[PROPOSAL_SERVER_HOST_KEY_ALGS] = get_cert ?
		    "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com" :
		    "sk-ecdsa-sha2-nistp256@openssh.com";
		break;
	case KT_ECDSA_P384_SK:
		myproposal[PROPOSAL_SERVER_HOST_KEY_ALGS] = get_cert ?
		    "sk-ecdsa-sha2-nistp384-cert-v01@openssh.com" :
		    "sk-ecdsa-sha2-nistp384@openssh.com";
		break;
	case KT_ED25519_SK:
		myproposal[PROPOSAL_SERVER_HOST_KEY_ALGS] = get_cert ?
		    "sk-ssh-ed25519-cert-v01@openssh.com" :
		    "sk-ssh-ed25519@openssh.com";
		break;
	default:
		fatal("unknown key type %d", c->c_keytype);
		break;
	}
	if ((r = kex_setup(c->c_ssh, myproposal)) != 0) {
		free(c->c_ssh);
		fprintf(stderr, "kex_setup: %s\n", ssh_err(r));
		exit(1);
	}
#ifdef WITH_OPENSSL
	c->c_ssh->kex->kex[KEX_DH_GRP1_SHA1] = kex_gen_client;
	c->c_ssh->kex->kex[KEX_DH_GRP14_SHA1] = kex_gen_client;
	c->c_ssh->kex->kex[KEX_DH_GRP14_SHA256] = kex_gen_client;
	c->c_ssh->kex->kex[KEX_DH_GRP16_SHA512] = kex_gen_client;
	c->c_ssh->kex->kex[KEX_DH_GRP18_SHA512] = kex_gen_client;
	c->c_ssh->kex->kex[KEX_DH_GEX_SHA1] = kexgex_client;
	c->c_ssh->kex->kex[KEX_DH_GEX_SHA256] = kexgex_client;
	c->c_ssh->kex->kex[KEX_ECDH_SHA2] = kex_gen_client;
#endif
	c->c_ssh->kex->kex[KEX_C25519_SHA256] = kex_gen_client;
	c->c_ssh->kex->kex[KEX_KEM_SNTRUP761X25519_SHA512] = kex_gen_client;
	c->c_ssh->kex->kex[KEX_KEM_MLKEM768X25519_SHA256] = kex_gen_client;
	c->c_ssh->kex->kex[KEX_KEM_MLKEM768ECDH_SHA256] = kex_gen_client;
	ssh_set_verify_host_key_callback(c->c_ssh, key_print_wrapper);
	/* The key exchange itself is driven from the event loop by conkex() */
	c->c_status = CS_KEX;
}

static void
keyprint_one(const char *host, struct sshkey *key)
{
	char *hostport = NULL, *hashed = NULL;
	const char *known_host;
	int r = 0;

	found_one = 1;

	if (print_sshfp) {
		export_dns_rr(host, key, stdout, 0, hashalg);
		return;
	}

	hostport = put_host_port(host, ssh_port);
	lowercase(hostport);
	if (hash_hosts && (hashed = host_hash(hostport, NULL, 0)) == NULL)
		fatal("host_hash failed");
	known_host = hash_hosts ? hashed : hostport;
	if (!get_cert)
		r = fprintf(stdout, "%s ", known_host);
	if (r >= 0 && sshkey_write(key, stdout) == 0)
		(void)fputs("\n", stdout);
	free(hashed);
	free(hostport);
}

static void
keyprint(con *c, struct sshkey *key)
{
	char *hosts = c->c_output_name ? c->c_output_name : c->c_name;
	char *host, *ohosts;

	if (key == NULL)
		return;
	if (get_cert || (!hash_hosts && ssh_port == SSH_DEFAULT_PORT)) {
		keyprint_one(hosts, key);
		return;
	}
	ohosts = hosts = xstrdup(hosts);
	while ((host = strsep(&hosts, ",")) != NULL)
		keyprint_one(host, key);
	free(ohosts);
}

/*
 * Pending connections cannot be serviced while we are blocked outside
 * the event loop (e.g. in getaddrinfo() or reading the host list), so
 * don't count that time against their timeouts.  Every deadline moves
 * by the same amount, which keeps the timeout queue in order.
 */
static void
conextend(const struct timespec *start)
{
	struct timespec blocked;
	con *c;

	monotime_ts(&blocked);
	timespecsub(&blocked, start, &blocked);
	TAILQ_FOREACH(c, &tq, c_link)
		timespecadd(&c->c_ts, &blocked, &c->c_ts);
}

static int
tcpconnect(char *host)
{
	struct addrinfo hints, *ai, *aitop;
	struct timespec start;
	char strport[NI_MAXSERV];
	int gaierr, s = -1;

	snprintf(strport, sizeof strport, "%d", ssh_port);
	memset(&hints, 0, sizeof(hints));
	hints.ai_family = IPv4or6;
	hints.ai_socktype = SOCK_STREAM;
	monotime_ts(&start);
	gaierr = getaddrinfo(host, strport, &hints, &aitop);
	conextend(&start);
	if (gaierr != 0) {
		error("getaddrinfo %s: %s", host, ssh_gai_strerror(gaierr));
		return -1;
	}
	for (ai = aitop; ai; ai = ai->ai_next) {
		s = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
		if (s == -1) {
			error("socket: %s", strerror(errno));
			continue;
		}
		if (set_nonblock(s) == -1)
			fatal_f("set_nonblock(%d)", s);
		if (connect(s, ai->ai_addr, ai->ai_addrlen) == -1 &&
		    errno != EINPROGRESS)
			error("connect (`%s'): %s", host, strerror(errno));
		else
			break;
		close(s);
		s = -1;
	}
	freeaddrinfo(aitop);
	return s;
}

static int
conalloc(const char *iname, const char *oname, int keytype)
{
	char *namebase, *name, *namelist;
	int s;

	namebase = namelist = xstrdup(iname);

	do {
		name = xstrsep(&namelist, ",");
		if (!name) {
			free(namebase);
			return (-1);
		}
	} while ((s = tcpconnect(name)) < 0);

	if (s >= maxfd)
		fatal("conalloc: fdno %d too high", s);
	if (fdcon[s].c_status)
		fatal("conalloc: attempt to reuse fdno %d", s);

	debug3_f("oname %s kt %d", oname, keytype);
	fdcon[s].c_fd = s;
	fdcon[s].c_status = CS_CON;
	fdcon[s].c_namebase = namebase;
	fdcon[s].c_name = name;
	fdcon[s].c_namelist = namelist;
	fdcon[s].c_output_name = xstrdup(oname);
	fdcon[s].c_keytype = keytype;
	fdcon[s].c_banner_len = 0;
	fdcon[s].c_banner_sent = 0;
	monotime_ts(&fdcon[s].c_ts);
	fdcon[s].c_ts.tv_sec += timeout;
	TAILQ_INSERT_TAIL(&tq, &fdcon[s], c_link);
	read_wait[s].fd = s;
	read_wait[s].events = POLLIN;
	ncon++;
	return (s);
}

static void
confree(int s)
{
	if (s >= maxfd || fdcon[s].c_status == CS_UNUSED)
		fatal("confree: attempt to free bad fdno %d", s);
	free(fdcon[s].c_namebase);
	free(fdcon[s].c_output_name);
	fdcon[s].c_status = CS_UNUSED;
	fdcon[s].c_keytype = 0;
	if (fdcon[s].c_ssh) {
		ssh_packet_close(fdcon[s].c_ssh);
		free(fdcon[s].c_ssh);
		fdcon[s].c_ssh = NULL;
	} else
		close(s);
	TAILQ_REMOVE(&tq, &fdcon[s], c_link);
	read_wait[s].fd = -1;
	read_wait[s].events = 0;
	ncon--;
}

static int
conrecycle(int s)
{
	con *c = &fdcon[s];
	int ret;

	ret = conalloc(c->c_namelist, c->c_output_name, c->c_keytype);
	confree(s);
	return (ret);
}

/*
 * Advance the key exchange as far as possible without blocking, so that
 * the event loop retains control of connection timeouts.  This continues
 * until an error occurs or until the key_print_wrapper() callback aborts
 * the key exchange.
 */
static void
conkex(int s)
{
	con *c = &fdcon[s];
	int r;

	if ((r = ssh_packet_process_read(c->c_ssh, s)) != 0 &&
	    (r != SSH_ERR_SYSTEM_ERROR || (errno != EAGAIN &&
	    errno != EWOULDBLOCK && errno != EINTR))) {
		debug_f("%s: read: %s", c->c_name, ssh_err(r));
		confree(s);
		return;
	}
	if ((r = ssh_dispatch_run(c->c_ssh, DISPATCH_NONBLOCK,
	    &c->c_done)) != 0 ||
	    (r = ssh_packet_write_poll(c->c_ssh)) != 0) {
		debug_f("%s: %s", c->c_name, ssh_err(r));
		confree(s);
		return;
	}
	read_wait[s].events = POLLIN;
	if (ssh_packet_have_data_to_write(c->c_ssh))
		read_wait[s].events |= POLLOUT;
}

static void
congreet(int s)
{
	int remote_major = 0, remote_minor = 0;
	ssize_t n;
	char buf[256], ch;
	char remote_version[sizeof buf];
	con *c = &fdcon[s];

	if (!c->c_banner_sent) {
		/* send client banner */
		n = snprintf(buf, sizeof buf, "SSH-%d.%d-OpenSSH-keyscan\r\n",
		    PROTOCOL_MAJOR_2, PROTOCOL_MINOR_2);
		if (n < 0 || (size_t)n >= sizeof(buf)) {
			error("snprintf: buffer too small");
			confree(s);
			return;
		}
		if (atomicio(vwrite, s, buf, n) != (size_t)n) {
			error("write (%s): %s", c->c_name, strerror(errno));
			confree(s);
			return;
		}
		c->c_banner_sent = 1;
	}

	/*
	 * Read the server banner as per RFC4253 section 4.2.  The "SSH-"
	 * protocol identification string may be preceded by an arbitrarily
	 * large banner which we must read and ignore.  Read a single byte
	 * at a time so that the event loop retains control of connection
	 * timeouts.  Partial lines are retained in the connection state
	 * between calls.
	 */
	n = read(s, &ch, sizeof(ch));
	if (n == -1 && (errno == EAGAIN || errno == EWOULDBLOCK ||
	    errno == EINTR))
		return;
	if (n != 1) {
		if (n == 0)
			errno = EPIPE;
		switch (errno) {
		case EPIPE:
			error("%s: Connection closed by remote host",
			    c->c_name);
			break;
		case ECONNREFUSED:
			break;
		default:
			error("read (%s): %s", c->c_name, strerror(errno));
			break;
		}
		conrecycle(s);
		return;
	}
	c->c_banner[c->c_banner_len++] = ch == '\r' ? '\n' : ch;
	if (ch != '\n') {
		if (c->c_banner_len < sizeof(c->c_banner) - 1)
			return; /* incomplete line */
		if (strncmp(c->c_banner, "SSH-", 4) == 0) {
			/* banner exceeds RFC 4253 s4.2 length limit */
			error("%s: greeting exceeds allowable length",
			    c->c_name);
			confree(s);
			return;
		}
		/* Discard an oversized pre-identification banner chunk. */
		c->c_banner_len = 0;
		return;
	}
	if (strncmp(c->c_banner, "SSH-", 4) != 0) {
		/* Ignore non-banner lines */
		c->c_banner_len = 0;
		return;
	}
	c->c_banner[c->c_banner_len++] = '\0';
	memcpy(buf, c->c_banner, c->c_banner_len);
	if ((c->c_ssh = ssh_packet_set_connection(NULL, s, s)) == NULL)
		fatal("ssh_packet_set_connection failed");
	ssh_packet_set_timeout(c->c_ssh, timeout, 1);
	ssh_set_app_data(c->c_ssh, c);	/* back link */
	c->c_ssh->compat = 0;
	if (sscanf(buf, "SSH-%d.%d-%[^\n]\n",
	    &remote_major, &remote_minor, remote_version) == 3)
		compat_banner(c->c_ssh, remote_version);
	if (!ssh2_capable(remote_major, remote_minor)) {
		debug("%s doesn't support ssh2", c->c_name);
		confree(s);
		return;
	}
	/* The comment names the host, which -H promises not to reveal */
	if (!quiet && !hash_hosts && !print_json) {
		fmprintf(stdout, "%c %s:%d %s\n", print_sshfp ? ';' : '#',
		    c->c_name, ssh_port, chop(buf));
	}
	keygrab_ssh2(c);
	conkex(s);
}

static void
conread(int s)
{
	con *c = &fdcon[s];

	switch (c->c_status) {
	case CS_CON:
		congreet(s);
		break;
	case CS_KEX:
		conkex(s);
		break;
	default:
		fatal("conread: invalid status %d", c->c_status);
	}
}

static void
conloop(void)
{
	struct timespec seltime, now;
	con *c;
	int i;

	monotime_ts(&now);
	c = TAILQ_FIRST(&tq);

	if (c && timespeccmp(&c->c_ts, &now, >))
		timespecsub(&c->c_ts, &now, &seltime);
	else
		timespecclear(&seltime);

	while (ppoll(read_wait, maxfd, &seltime, NULL) == -1) {
		if (errno == EAGAIN || errno == EINTR || errno == EWOULDBLOCK)
			continue;
		error("poll error");
	}

	for (i = 0; i < maxfd; i++) {
		if (read_wait[i].revents & (POLLHUP|POLLERR|POLLNVAL))
			confree(i);
		else if (read_wait[i].revents & (POLLIN|POLLOUT))
			conread(i);
	}

	c = TAILQ_FIRST(&tq);
	while (c && timespeccmp(&c->c_ts, &now, <)) {
		int s = c->c_fd;

		c = TAILQ_NEXT(c, c_link);
		conrecycle(s);
	}
}

static void
do_one_host(char *host)
{
	char *name = strnnsep(&host, " \t\n");
	char *oname;
	int j;

	if (name == NULL)
		return;
	/*
	 * The optional output name list is the next field. Don't let the
	 * whitespace that separates it from the address list leak into it.
	 */
	if ((oname = strnnsep(&host, " \t\n")) == NULL)
		oname = name;
	for (j = KT_MIN; j <= KT_MAX; j *= 2) {
		if (get_keytypes & j) {
			while (ncon >= MAXCON)
				conloop();
			conalloc(name, oname, j);
		}
	}
}

static void
do_host(char *host)
{
	char daddr[128];
	struct xaddr addr, end_addr;
	u_int masklen;

	if (host == NULL)
		return;
	if (strchr(host, ' ') != NULL || strchr(host, '\t') != NULL ||
	    addr_pton_cidr(host, &addr, &masklen) != 0) {
		/* Assume argument is a hostname, or "hostname namelist". */
		do_one_host(host);
	} else {
		/* Argument is a CIDR range */
		debug("CIDR range %s", host);
		end_addr = addr;
		if (addr_host_to_all1s(&end_addr, masklen) != 0)
			goto badaddr;
		/*
		 * Note: we deliberately include the all-zero/ones addresses.
		 */
		for (;;) {
			if (addr_ntop(&addr, daddr, sizeof(daddr)) != 0) {
 badaddr:
				error("Invalid address %s", host);
				return;
			}
			debug("CIDR expand: address %s", daddr);
			do_one_host(daddr);
			if (addr_cmp(&addr, &end_addr) == 0)
				break;
			addr_increment(&addr);
		}
	}
}

static void
usage(void)
{
	fprintf(stderr,
	    "usage: ssh-keyscan [-46cDHqv] [-f file] [-O option] [-p port] [-T timeout]\n"
	    "                   [-t type] [host | addrlist namelist]\n");
	exit(1);
}

int
main(int argc, char **argv)
{
	int debug_flag = 0, log_level = SYSLOG_LEVEL_INFO;
	int opt, fopt_count = 0, j;
	char *tname, *cp, *line = NULL;
	size_t linesize = 0;
	ssize_t linelen;
	struct timespec start;
	FILE *fp;

	extern int optind;
	extern char *optarg;

	__progname = ssh_get_progname(argv[0]);
	seed_rng();
	TAILQ_INIT(&tq);

	/* Ensure that fds 0, 1 and 2 are open or directed to /dev/null */
	sanitise_stdfd();

	if (argc <= 1)
		usage();

	while ((opt = getopt(argc, argv, "cDHqv46O:p:T:t:f:")) != -1) {
		switch (opt) {
		case 'H':
			hash_hosts = 1;
			break;
		case 'c':
			get_cert = 1;
			break;
		case 'D':
			print_sshfp = 1;
			break;
		case 'p':
			ssh_port = a2port(optarg);
			if (ssh_port <= 0) {
				fprintf(stderr, "Bad port '%s'\n", optarg);
				exit(1);
			}
			break;
		case 'T':
			timeout = convtime(optarg);
			if (timeout == -1 || timeout == 0) {
				fprintf(stderr, "Bad timeout '%s'\n", optarg);
				usage();
			}
			break;
		case 'v':
			if (!debug_flag) {
				debug_flag = 1;
				log_level = SYSLOG_LEVEL_DEBUG1;
			}
			else if (log_level < SYSLOG_LEVEL_DEBUG3)
				log_level++;
			else
				fatal("Too high debugging level.");
			break;
		case 'q':
			quiet = 1;
			break;
		case 'f':
			if (strcmp(optarg, "-") == 0)
				optarg = NULL;
			argv[fopt_count++] = optarg;
			break;
		case 'O':
			/* Maybe other misc options in the future too */
			if (strcmp(optarg, "json") == 0) {
				print_json = 1;
				break;
			}
			if (strncmp(optarg, "hashalg=", 8) != 0)
				fatal("Unsupported -O option");
			if ((hashalg = ssh_digest_alg_by_name(
			    optarg + 8)) == -1)
				fatal("Unsupported hash algorithm");
			break;
		case 't':
			get_keytypes = 0;
			tname = strtok(optarg, ",");
			while (tname) {
				int type = sshkey_type_from_shortname(tname);

				switch (type) {
				case KEY_ECDSA:
					get_keytypes |= KT_ECDSA;
					break;
				case KEY_RSA:
					get_keytypes |= KT_RSA;
					break;
				case KEY_ED25519:
					get_keytypes |= KT_ED25519;
					break;
				case KEY_ED25519_SK:
					get_keytypes |= KT_ED25519_SK;
					break;
				case KEY_ECDSA_P256_SK:
					get_keytypes |= KT_ECDSA_SK;
					break;
				case KEY_ECDSA_P384_SK:
					get_keytypes |= KT_ECDSA_P384_SK;
					break;
				case KEY_MLDSA44_ED25519:
					get_keytypes |= KT_MLDSA44_ED25519;
					break;
				case KEY_MLDSA87_P384:
					get_keytypes |= KT_MLDSA87_P384;
					break;
				case KEY_UNSPEC:
				default:
					fatal("Unknown key type \"%s\"", tname);
				}
				tname = strtok(NULL, ",");
			}
			break;
		case '4':
			IPv4or6 = AF_INET;
			break;
		case '6':
			IPv4or6 = AF_INET6;
			break;
		default:
			usage();
		}
	}
	if (print_json && (print_sshfp || hash_hosts))
		fatal("-O json cannot be used with -D or -H");
	if (optind == argc && !fopt_count)
		usage();

	log_init("ssh-keyscan", log_level, SYSLOG_FACILITY_USER, 1);

	maxfd = fdlim_get(1);
	if (maxfd < 0)
		fatal("%s: fdlim_get: bad value", __progname);
	if (maxfd > MAXMAXFD)
		maxfd = MAXMAXFD;
	if (MAXCON <= 0)
		fatal("%s: not enough file descriptors", __progname);
	if (maxfd > fdlim_get(0))
		fdlim_set(maxfd);
	fdcon = xcalloc(maxfd, sizeof(con));
	read_wait = xcalloc(maxfd, sizeof(struct pollfd));
	for (j = 0; j < maxfd; j++)
		read_wait[j].fd = -1;

	ssh_signal(SIGPIPE, SIG_IGN);
	for (j = 0; j < fopt_count; j++) {
		if (argv[j] == NULL)
			fp = stdin;
		else if ((fp = fopen(argv[j], "r")) == NULL)
			fatal("%s: %s: %s", __progname,
			    fp == stdin ? "<stdin>" : argv[j], strerror(errno));

		for (;;) {
			monotime_ts(&start);
			linelen = getline(&line, &linesize, fp);
			conextend(&start);
			if (linelen == -1)
				break;
			/* Chomp off trailing whitespace and comments */
			if ((cp = strchr(line, '#')) == NULL)
				cp = line + strlen(line) - 1;
			while (cp >= line) {
				if (*cp == ' ' || *cp == '\t' ||
				    *cp == '\n' || *cp == '#')
					*cp-- = '\0';
				else
					break;
			}

			/* Skip empty lines */
			if (*line == '\0')
				continue;

			do_host(line);
		}

		if (ferror(fp))
			fatal("%s: %s: %s", __progname,
			    fp == stdin ? "<stdin>" : argv[j], strerror(errno));

		if (fp != stdin)
			fclose(fp);
	}
	free(line);

	while (optind < argc)
		do_host(argv[optind++]);

	while (ncon > 0)
		conloop();

	return found_one ? 0 : 1;
}
