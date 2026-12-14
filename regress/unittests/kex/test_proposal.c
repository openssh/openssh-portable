/* 	$OpenBSD: test_proposal.c,v 1.4 2026/12/14 08:15:29 djm Exp $ */
/*
 * Regress test KEX
 *
 * Placed in the public domain
 */

#include "includes.h"

#include <sys/types.h>
#include <signal.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "../test_helper/test_helper.h"

#include "cipher.h"
#include "compat.h"
#include "ssherr.h"
#include "sshbuf.h"
#include "kex.h"
#include "myproposal.h"
#include "packet.h"
#include "xmalloc.h"

void kex_proposal_tests(void);
void kex_proposal_populate_tests(void);
void kex_names_tests(void);
void kex_names_valid_tests(void);

#define CURVE25519 "curve25519-sha256@libssh.org"
#define DHGEX1 "diffie-hellman-group-exchange-sha1"
#define DHGEX256 "diffie-hellman-group-exchange-sha256"
#define KEXALGOS CURVE25519","DHGEX256","DHGEX1
void
kex_proposal_tests(void)
{
	size_t i;
	struct ssh ssh;
	char *result, *out, *in;
	struct {
		char *in;	/* TODO: make this const */
		char *out;
		int compat;
	} tests[] = {
		{ KEXALGOS, KEXALGOS, 0},
		{ KEXALGOS, DHGEX256","DHGEX1, SSH_BUG_CURVE25519PAD },
		{ KEXALGOS, CURVE25519, SSH_OLD_DHGEX },
		{ "a,"KEXALGOS, "a", SSH_BUG_CURVE25519PAD|SSH_OLD_DHGEX },
		/* TODO: enable once compat_kex_proposal doesn't fatal() */
		/* { KEXALGOS, "", SSH_BUG_CURVE25519PAD|SSH_OLD_DHGEX }, */
	};

	TEST_START("compat_kex_proposal");
	for (i = 0; i < sizeof(tests) / sizeof(*tests); i++) {
		ssh.compat = tests[i].compat;
		/* match entire string */
		result = compat_kex_proposal(&ssh, tests[i].in);
		ASSERT_STRING_EQ(result, tests[i].out);
		free(result);
		/* match at end */
		in = kex_names_cat("a", tests[i].in);
		out = kex_names_cat("a", tests[i].out);
		result = compat_kex_proposal(&ssh, in);
		ASSERT_STRING_EQ(result, out);
		free(result); free(in); free(out);
		/* match at start */
		in = kex_names_cat(tests[i].in, "a");
		out = kex_names_cat(tests[i].out, "a");
		result = compat_kex_proposal(&ssh, in);
		ASSERT_STRING_EQ(result, out);
		free(result); free(in); free(out);
		/* match in middle */
		xasprintf(&in, "a,%s,b", tests[i].in);
		if (*(tests[i].out) == '\0')
			out = xstrdup("a,b");
		else
			xasprintf(&out, "a,%s,b", tests[i].out);
		result = compat_kex_proposal(&ssh, in);
		ASSERT_STRING_EQ(result, out);
		free(result); free(in); free(out);
	}
	TEST_DONE();
}

void
kex_proposal_populate_tests(void)
{
	char *prop[PROPOSAL_MAX], *kexalgs, *ciphers, *macs, *hkalgs;
	const char *comp = compression_alg_list(0);
	int i;
	struct ssh ssh;
	struct kex kex;

	kexalgs = kex_alg_list(',');
	ciphers = cipher_alg_list(',', 0);
	macs = mac_alg_list(',');
	hkalgs = kex_alg_list(',');

	ssh.kex = &kex;
	TEST_START("compat_kex_proposal_populate");
	for (i = 0; i <= 1; i++) {
		kex.server = i;
		for (ssh.compat = 0; ssh.compat < 0x40000000; ) {
			kex_proposal_populate_entries(&ssh, prop, NULL, NULL,
			    NULL, NULL, NULL);
			kex_proposal_free_entries(prop);
			kex_proposal_populate_entries(&ssh, prop, kexalgs,
			    ciphers, macs, hkalgs, comp);
			kex_proposal_free_entries(prop);
			if (ssh.compat == 0)
				ssh.compat = 1;
			else
				ssh.compat <<= 1;
		}
	}

	free(kexalgs);
	free(ciphers);
	free(macs);
	free(hkalgs);
}

void
kex_names_valid_tests(void)
{
	TEST_START("kex_names_valid");
	ASSERT_INT_EQ(kex_names_valid(NULL), 0);
	ASSERT_INT_EQ(kex_names_valid(""), 0);
	ASSERT_INT_EQ(kex_names_valid(","), 0);
	ASSERT_INT_EQ(kex_names_valid("curve25519-sha256"), 1);
	ASSERT_INT_EQ(kex_names_valid("curve25519-sha256,not-a-kex"), 0);
	ASSERT_INT_EQ(kex_names_valid(",curve25519-sha256"), 0);
	ASSERT_INT_EQ(kex_names_valid(",not-a-kex"), 0);
	ASSERT_INT_EQ(kex_names_valid("curve25519-sha256,"), 0);
	ASSERT_INT_EQ(
	    kex_names_valid("curve25519-sha256,,curve25519-sha256"), 0);
	ASSERT_INT_EQ(kex_names_valid("curve25519-sha256,,not-a-kex"), 0);
	TEST_DONE();
}

void
kex_names_tests(void)
{
	char *s;

	TEST_START("kex_names_cat");
	ASSERT_PTR_EQ(kex_names_cat(NULL, NULL), NULL);
	s = kex_names_cat(NULL, "");
	ASSERT_STRING_EQ(s, "");
	free(s);
	s = kex_names_cat("", "");
	ASSERT_STRING_EQ(s, "");
	free(s);
	s = kex_names_cat(",", ",");
	ASSERT_STRING_EQ(s, "");
	free(s);
	s = kex_names_cat("a,b", "b,c");
	ASSERT_STRING_EQ(s, "a,b,c");
	free(s);
	s = kex_names_cat("curve25519-sha256",
	    ",sntrup761x25519-sha512@openssh.com");
	ASSERT_STRING_EQ(s,
	    "curve25519-sha256,sntrup761x25519-sha512@openssh.com");
	free(s);
	s = kex_names_cat(",a,,b,", ",b,,c,");
	ASSERT_STRING_EQ(s, "a,b,c");
	free(s);
	TEST_DONE();

	TEST_START("kex_assemble_names");
	s = xstrdup("+,sntrup761x25519-sha512@openssh.com");
	ASSERT_INT_EQ(kex_assemble_names(&s, "curve25519-sha256",
	    "curve25519-sha256,sntrup761x25519-sha512@openssh.com"), 0);
	ASSERT_STRING_EQ(s,
	    "curve25519-sha256,sntrup761x25519-sha512@openssh.com");
	free(s);
	s = xstrdup("^,sntrup761x25519-sha512@openssh.com");
	ASSERT_INT_EQ(kex_assemble_names(&s,
	    "curve25519-sha256,sntrup761x25519-sha512@openssh.com",
	    "curve25519-sha256,sntrup761x25519-sha512@openssh.com"), 0);
	ASSERT_STRING_EQ(s,
	    "sntrup761x25519-sha512@openssh.com,curve25519-sha256");
	free(s);
	TEST_DONE();
}
