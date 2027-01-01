/* 	$OpenBSD: test_file.c,v 1.17 2026/12/06 01:24:14 djm Exp $ */
/*
 * Regress test for sshkey.h key management API
 *
 * Placed in the public domain
 */

#include "includes.h"

#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifdef WITH_OPENSSL
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/rsa.h>
#include <openssl/objects.h>
#endif /* WITH_OPENSSL */

#include "../test_helper/test_helper.h"

#include "ssherr.h"
#include "authfile.h"
#include "crypto_api.h"
#include "sshkey.h"
#include "sshbuf.h"
#include "digest.h"
#include "sk-api.h"

#include "common.h"

void sshkey_file_tests(void);

#ifdef ENABLE_SK
static struct sshbuf *
build_ed25519_sk_priv(const struct sshkey *k, const struct sshbuf *reserved)
{
	struct sshbuf *b = sshbuf_new();

	ASSERT_PTR_NE(b, NULL);
	ASSERT_INT_EQ(sshbuf_put_cstring(b, sshkey_ssh_name(k)), 0);
	ASSERT_INT_EQ(sshbuf_put_string(b, k->ed25519_pk, ED25519_PK_SZ), 0);
	ASSERT_INT_EQ(sshbuf_put_cstring(b, k->sk_application), 0);
	ASSERT_INT_EQ(sshbuf_put_u8(b, k->sk_flags), 0);
	ASSERT_INT_EQ(sshbuf_put_stringb(b, k->sk_key_handle), 0);
	ASSERT_INT_EQ(sshbuf_put_stringb(b, reserved), 0);
	return b;
}

static struct sshbuf *
get_sk_reserved_from_priv(struct sshbuf *priv)
{
	struct sshbuf *copy = sshbuf_fromb(priv);
	struct sshbuf *res = NULL;
	uint8_t flags;

	ASSERT_PTR_NE(copy, NULL);
	ASSERT_INT_EQ(sshbuf_get_string_direct(copy, NULL, NULL), 0); /* type */
	ASSERT_INT_EQ(sshbuf_get_string_direct(copy, NULL, NULL), 0); /* pk */
	ASSERT_INT_EQ(sshbuf_get_string_direct(copy, NULL, NULL), 0); /* app */
	ASSERT_INT_EQ(sshbuf_get_u8(copy, &flags), 0);
	ASSERT_INT_EQ(sshbuf_get_string_direct(copy, NULL, NULL), 0); /* kh */
	ASSERT_INT_EQ(sshbuf_froms(copy, &res), 0);
	ASSERT_SIZE_T_EQ(sshbuf_len(copy), 0);
	sshbuf_free(copy);
	return res;
}

static void
sk_credprotect_tests(struct sshkey *k1)
{
	static const uint8_t levels[] = {
		SSH_SK_CRED_PROTECT_UV_OPTIONAL,
		SSH_SK_CRED_PROTECT_UV_OPTIONAL_WITH_ID,
		SSH_SK_CRED_PROTECT_UV_REQUIRED,
		4, /* forward-compatible future level */
	};
	static const u_char ext_val[4] = { 0xde, 0xad, 0xbe, 0xef };
	struct sshbuf *buf, *res, *ext, *val, *bad;
	struct sshkey *k2 = NULL;
	size_t i, orig_res_len;

	TEST_START("SK credprotect 0 serializes empty reserved");
	k1->sk_credprotect = SSH_SK_CRED_PROTECT_NONE;
	sshbuf_reset(k1->sk_reserved);
	buf = sshbuf_new();
	ASSERT_PTR_NE(buf, NULL);
	ASSERT_INT_EQ(sshkey_private_serialize(k1, buf), 0);
	res = get_sk_reserved_from_priv(buf);
	ASSERT_SIZE_T_EQ(sshbuf_len(res), 0);
	sshbuf_free(res);
	ASSERT_INT_EQ(sshkey_private_deserialize(buf, &k2), 0);
	ASSERT_PTR_NE(k2, NULL);
	ASSERT_INT_EQ(k2->sk_credprotect, SSH_SK_CRED_PROTECT_NONE);
	ASSERT_SIZE_T_EQ(sshbuf_len(k2->sk_reserved), 0);
	sshkey_free(k2);
	sshbuf_free(buf);
	TEST_DONE();

	TEST_START("SK credprotect round-trip levels 1..4");
	for (i = 0; i < sizeof(levels); i++) {
		k1->sk_credprotect = levels[i];
		sshbuf_reset(k1->sk_reserved);
		buf = sshbuf_new();
		ASSERT_PTR_NE(buf, NULL);
		ASSERT_INT_EQ(sshkey_private_serialize(k1, buf), 0);
		res = get_sk_reserved_from_priv(buf);
		ASSERT_SIZE_T_EQ(sshbuf_len(res),
		    4 + strlen("credprotect") + 4 + 1);
		sshbuf_free(res);
		k2 = NULL;
		ASSERT_INT_EQ(sshkey_private_deserialize(buf, &k2), 0);
		ASSERT_PTR_NE(k2, NULL);
		ASSERT_INT_EQ(k2->sk_credprotect, levels[i]);
		ASSERT_SIZE_T_EQ(sshbuf_len(k2->sk_reserved), 0);
		sshkey_free(k2);
		sshbuf_free(buf);
	}
	TEST_DONE();

	TEST_START("SK unknown extension preserved alongside credprotect");
	ext = sshbuf_new();
	ASSERT_PTR_NE(ext, NULL);
	ASSERT_INT_EQ(sshbuf_put_cstring(ext, "future-ext"), 0);
	ASSERT_INT_EQ(sshbuf_put_string(ext, ext_val, sizeof(ext_val)), 0);
	sshbuf_reset(k1->sk_reserved);
	ASSERT_INT_EQ(sshbuf_putb(k1->sk_reserved, ext), 0);
	orig_res_len = sshbuf_len(k1->sk_reserved);
	k1->sk_credprotect = SSH_SK_CRED_PROTECT_UV_REQUIRED;
	buf = sshbuf_new();
	ASSERT_PTR_NE(buf, NULL);
	ASSERT_INT_EQ(sshkey_private_serialize(k1, buf), 0);
	/* Ensure original key's sk_reserved was not mutated. */
	ASSERT_SIZE_T_EQ(sshbuf_len(k1->sk_reserved), orig_res_len);
	ASSERT_MEM_EQ(sshbuf_ptr(k1->sk_reserved), sshbuf_ptr(ext),
	    sshbuf_len(ext));
	k2 = NULL;
	ASSERT_INT_EQ(sshkey_private_deserialize(buf, &k2), 0);
	ASSERT_PTR_NE(k2, NULL);
	ASSERT_INT_EQ(k2->sk_credprotect, SSH_SK_CRED_PROTECT_UV_REQUIRED);
	ASSERT_SIZE_T_EQ(sshbuf_len(k2->sk_reserved), sshbuf_len(ext));
	ASSERT_MEM_EQ(sshbuf_ptr(k2->sk_reserved), sshbuf_ptr(ext),
	    sshbuf_len(ext));
	sshbuf_free(buf);
	TEST_DONE();

	TEST_START("SK credprotect and unknown ext survive shield/unshield");
	ASSERT_INT_EQ(sshkey_shield_private(k2), 0);
	ASSERT_INT_EQ(sshkey_is_shielded(k2), 1);
	ASSERT_INT_EQ(k2->sk_credprotect, SSH_SK_CRED_PROTECT_UV_REQUIRED);
	ASSERT_INT_EQ(sshkey_unshield_private(k2), 0);
	ASSERT_INT_EQ(sshkey_is_shielded(k2), 0);
	ASSERT_INT_EQ(k2->sk_credprotect, SSH_SK_CRED_PROTECT_UV_REQUIRED);
	ASSERT_SIZE_T_EQ(sshbuf_len(k2->sk_reserved), sshbuf_len(ext));
	ASSERT_MEM_EQ(sshbuf_ptr(k2->sk_reserved), sshbuf_ptr(ext),
	    sshbuf_len(ext));
	sshkey_free(k2);
	sshbuf_free(ext);
	sshbuf_reset(k1->sk_reserved);
	k1->sk_credprotect = SSH_SK_CRED_PROTECT_NONE;
	TEST_DONE();

	TEST_START("SK reject malformed reserved extension framing");
	/* Key without value */
	bad = sshbuf_new();
	ASSERT_PTR_NE(bad, NULL);
	ASSERT_INT_EQ(sshbuf_put_cstring(bad, "future-ext"), 0);
	buf = build_ed25519_sk_priv(k1, bad);
	k2 = NULL;
	ASSERT_INT_EQ(sshkey_private_deserialize(buf, &k2),
	    SSH_ERR_INVALID_FORMAT);
	ASSERT_PTR_EQ(k2, NULL);
	sshbuf_free(buf);
	/* Truncated length prefix */
	sshbuf_reset(bad);
	ASSERT_INT_EQ(sshbuf_put_u8(bad, 0x00), 0);
	ASSERT_INT_EQ(sshbuf_put_u8(bad, 0x04), 0);
	buf = build_ed25519_sk_priv(k1, bad);
	k2 = NULL;
	ASSERT_INT_EQ(sshkey_private_deserialize(buf, &k2),
	    SSH_ERR_INVALID_FORMAT);
	ASSERT_PTR_EQ(k2, NULL);
	sshbuf_free(buf);
	sshbuf_free(bad);
	TEST_DONE();

	TEST_START("SK reject duplicate credprotect extension");
	bad = sshbuf_new();
	val = sshbuf_new();
	ASSERT_PTR_NE(bad, NULL);
	ASSERT_PTR_NE(val, NULL);
	ASSERT_INT_EQ(sshbuf_put_u8(val, SSH_SK_CRED_PROTECT_UV_OPTIONAL), 0);
	ASSERT_INT_EQ(sshbuf_put_cstring(bad, "credprotect"), 0);
	ASSERT_INT_EQ(sshbuf_put_stringb(bad, val), 0);
	ASSERT_INT_EQ(sshbuf_put_cstring(bad, "credprotect"), 0);
	ASSERT_INT_EQ(sshbuf_put_stringb(bad, val), 0);
	buf = build_ed25519_sk_priv(k1, bad);
	k2 = NULL;
	ASSERT_INT_EQ(sshkey_private_deserialize(buf, &k2),
	    SSH_ERR_INVALID_FORMAT);
	ASSERT_PTR_EQ(k2, NULL);
	sshbuf_free(buf);
	sshbuf_free(val);
	sshbuf_free(bad);
	TEST_DONE();

	TEST_START("SK reject invalid credprotect lengths and values");
	/* Length 0 */
	bad = sshbuf_new();
	val = sshbuf_new();
	ASSERT_PTR_NE(bad, NULL);
	ASSERT_PTR_NE(val, NULL);
	ASSERT_INT_EQ(sshbuf_put_cstring(bad, "credprotect"), 0);
	ASSERT_INT_EQ(sshbuf_put_stringb(bad, val), 0);
	buf = build_ed25519_sk_priv(k1, bad);
	k2 = NULL;
	ASSERT_INT_EQ(sshkey_private_deserialize(buf, &k2),
	    SSH_ERR_INVALID_FORMAT);
	ASSERT_PTR_EQ(k2, NULL);
	sshbuf_free(buf);
	/* Length 2 */
	sshbuf_reset(bad);
	sshbuf_reset(val);
	ASSERT_INT_EQ(sshbuf_put_u8(val, SSH_SK_CRED_PROTECT_UV_REQUIRED), 0);
	ASSERT_INT_EQ(sshbuf_put_u8(val, 0), 0);
	ASSERT_INT_EQ(sshbuf_put_cstring(bad, "credprotect"), 0);
	ASSERT_INT_EQ(sshbuf_put_stringb(bad, val), 0);
	buf = build_ed25519_sk_priv(k1, bad);
	k2 = NULL;
	ASSERT_INT_EQ(sshkey_private_deserialize(buf, &k2),
	    SSH_ERR_INVALID_FORMAT);
	ASSERT_PTR_EQ(k2, NULL);
	sshbuf_free(buf);
	/* Length 4 (e.g. uint32 instead of uint8) */
	sshbuf_reset(bad);
	sshbuf_reset(val);
	ASSERT_INT_EQ(sshbuf_put_u32(val, SSH_SK_CRED_PROTECT_UV_REQUIRED), 0);
	ASSERT_INT_EQ(sshbuf_put_cstring(bad, "credprotect"), 0);
	ASSERT_INT_EQ(sshbuf_put_stringb(bad, val), 0);
	buf = build_ed25519_sk_priv(k1, bad);
	k2 = NULL;
	ASSERT_INT_EQ(sshkey_private_deserialize(buf, &k2),
	    SSH_ERR_INVALID_FORMAT);
	ASSERT_PTR_EQ(k2, NULL);
	sshbuf_free(buf);
	/* Value 0 */
	sshbuf_reset(bad);
	sshbuf_reset(val);
	ASSERT_INT_EQ(sshbuf_put_u8(val, 0), 0);
	ASSERT_INT_EQ(sshbuf_put_cstring(bad, "credprotect"), 0);
	ASSERT_INT_EQ(sshbuf_put_stringb(bad, val), 0);
	buf = build_ed25519_sk_priv(k1, bad);
	k2 = NULL;
	ASSERT_INT_EQ(sshkey_private_deserialize(buf, &k2),
	    SSH_ERR_INVALID_FORMAT);
	ASSERT_PTR_EQ(k2, NULL);
	sshbuf_free(buf);
	sshbuf_free(val);
	sshbuf_free(bad);
	TEST_DONE();
}
#endif /* ENABLE_SK */

void
sshkey_file_tests(void)
{
	struct sshkey *k1, *k2;
	struct sshbuf *buf, *pw;
#ifdef WITH_OPENSSL
	BIGNUM *a, *b, *c;
#endif
	char *cp;

	TEST_START("load passphrase");
	pw = load_text_file("pw");
	TEST_DONE();


#ifdef WITH_OPENSSL
	TEST_START("parse RSA from private");
	buf = load_file("rsa_1");
	ASSERT_INT_EQ(sshkey_parse_private_fileblob(buf, "", &k1, NULL), 0);
	sshbuf_free(buf);
	ASSERT_PTR_NE(k1, NULL);
	a = load_bignum("rsa_1.param.n");
	b = load_bignum("rsa_1.param.p");
	c = load_bignum("rsa_1.param.q");
	ASSERT_BIGNUM_EQ(rsa_n(k1), a);
	ASSERT_BIGNUM_EQ(rsa_p(k1), b);
	ASSERT_BIGNUM_EQ(rsa_q(k1), c);
	BN_free(a);
	BN_free(b);
	BN_free(c);
	TEST_DONE();

	TEST_START("parse RSA from private w/ passphrase");
	buf = load_file("rsa_1_pw");
	ASSERT_INT_EQ(sshkey_parse_private_fileblob(buf,
	    (const char *)sshbuf_ptr(pw), &k2, NULL), 0);
	sshbuf_free(buf);
	ASSERT_PTR_NE(k2, NULL);
	ASSERT_INT_EQ(sshkey_equal(k1, k2), 1);
	sshkey_free(k2);
	TEST_DONE();

	TEST_START("parse RSA from new-format");
	buf = load_file("rsa_n");
	ASSERT_INT_EQ(sshkey_parse_private_fileblob(buf, "", &k2, NULL), 0);
	sshbuf_free(buf);
	ASSERT_PTR_NE(k2, NULL);
	ASSERT_INT_EQ(sshkey_equal(k1, k2), 1);
	sshkey_free(k2);
	TEST_DONE();

	TEST_START("parse RSA from new-format w/ passphrase");
	buf = load_file("rsa_n_pw");
	ASSERT_INT_EQ(sshkey_parse_private_fileblob(buf,
	    (const char *)sshbuf_ptr(pw), &k2, NULL), 0);
	sshbuf_free(buf);
	ASSERT_PTR_NE(k2, NULL);
	ASSERT_INT_EQ(sshkey_equal(k1, k2), 1);
	sshkey_free(k2);
	TEST_DONE();

	TEST_START("load RSA from public");
	ASSERT_INT_EQ(sshkey_load_public(test_data_file("rsa_1.pub"), &k2,
	    NULL), 0);
	ASSERT_PTR_NE(k2, NULL);
	ASSERT_INT_EQ(sshkey_equal(k1, k2), 1);
	sshkey_free(k2);
	TEST_DONE();

	TEST_START("load RSA cert with SHA1 signature");
	ASSERT_INT_EQ(sshkey_load_cert(test_data_file("rsa_1_sha1"), &k2), 0);
	ASSERT_PTR_NE(k2, NULL);
	ASSERT_INT_EQ(k2->type, KEY_RSA_CERT);
	ASSERT_INT_EQ(sshkey_equal_public(k1, k2), 1);
	ASSERT_STRING_EQ(k2->cert->signature_type, "ssh-rsa");
	sshkey_free(k2);
	TEST_DONE();

	TEST_START("load RSA cert with SHA512 signature");
	ASSERT_INT_EQ(sshkey_load_cert(test_data_file("rsa_1_sha512"), &k2), 0);
	ASSERT_PTR_NE(k2, NULL);
	ASSERT_INT_EQ(k2->type, KEY_RSA_CERT);
	ASSERT_INT_EQ(sshkey_equal_public(k1, k2), 1);
	ASSERT_STRING_EQ(k2->cert->signature_type, "rsa-sha2-512");
	sshkey_free(k2);
	TEST_DONE();

	TEST_START("load RSA cert");
	ASSERT_INT_EQ(sshkey_load_cert(test_data_file("rsa_1"), &k2), 0);
	ASSERT_PTR_NE(k2, NULL);
	ASSERT_INT_EQ(k2->type, KEY_RSA_CERT);
	ASSERT_INT_EQ(sshkey_equal(k1, k2), 0);
	ASSERT_INT_EQ(sshkey_equal_public(k1, k2), 1);
	TEST_DONE();

	TEST_START("RSA key hex fingerprint");
	buf = load_text_file("rsa_1.fp");
	cp = sshkey_fingerprint(k1, SSH_DIGEST_SHA256, SSH_FP_BASE64);
	ASSERT_PTR_NE(cp, NULL);
	ASSERT_STRING_EQ(cp, (const char *)sshbuf_ptr(buf));
	sshbuf_free(buf);
	free(cp);
	TEST_DONE();

	TEST_START("RSA cert hex fingerprint");
	buf = load_text_file("rsa_1-cert.fp");
	cp = sshkey_fingerprint(k2, SSH_DIGEST_SHA256, SSH_FP_BASE64);
	ASSERT_PTR_NE(cp, NULL);
	ASSERT_STRING_EQ(cp, (const char *)sshbuf_ptr(buf));
	sshbuf_free(buf);
	free(cp);
	sshkey_free(k2);
	TEST_DONE();

	TEST_START("RSA key bubblebabble fingerprint");
	buf = load_text_file("rsa_1.fp.bb");
	cp = sshkey_fingerprint(k1, SSH_DIGEST_SHA1, SSH_FP_BUBBLEBABBLE);
	ASSERT_PTR_NE(cp, NULL);
	ASSERT_STRING_EQ(cp, (const char *)sshbuf_ptr(buf));
	sshbuf_free(buf);
	free(cp);
	TEST_DONE();

	sshkey_free(k1);


	TEST_START("parse ECDSA from private");
	buf = load_file("ecdsa_1");
	ASSERT_INT_EQ(sshkey_parse_private_fileblob(buf, "", &k1, NULL), 0);
	sshbuf_free(buf);
	ASSERT_PTR_NE(k1, NULL);
	buf = load_text_file("ecdsa_1.param.curve");
	ASSERT_STRING_EQ((const char *)sshbuf_ptr(buf),
	    OBJ_nid2sn(k1->ecdsa_nid));
	sshbuf_free(buf);
#ifndef OPENSSL_IS_BORINGSSL /* lacks EC_POINT_point2bn() */
	a = load_bignum("ecdsa_1.param.priv");
	b = load_bignum("ecdsa_1.param.pub");
	c = EC_POINT_point2bn(EC_KEY_get0_group(EVP_PKEY_get0_EC_KEY(k1->pkey)),
	    EC_KEY_get0_public_key(EVP_PKEY_get0_EC_KEY(k1->pkey)),
	    POINT_CONVERSION_UNCOMPRESSED, NULL, NULL);
	ASSERT_PTR_NE(c, NULL);
	ASSERT_BIGNUM_EQ(
	    EC_KEY_get0_private_key(EVP_PKEY_get0_EC_KEY(k1->pkey)), a);
	ASSERT_BIGNUM_EQ(b, c);
	BN_free(a);
	BN_free(b);
	BN_free(c);
#endif /* OPENSSL_IS_BORINGSSL */
	TEST_DONE();

	TEST_START("parse ECDSA from private w/ passphrase");
	buf = load_file("ecdsa_1_pw");
	ASSERT_INT_EQ(sshkey_parse_private_fileblob(buf,
	    (const char *)sshbuf_ptr(pw), &k2, NULL), 0);
	sshbuf_free(buf);
	ASSERT_PTR_NE(k2, NULL);
	ASSERT_INT_EQ(sshkey_equal(k1, k2), 1);
	sshkey_free(k2);
	TEST_DONE();

	TEST_START("parse ECDSA from new-format");
	buf = load_file("ecdsa_n");
	ASSERT_INT_EQ(sshkey_parse_private_fileblob(buf, "", &k2, NULL), 0);
	sshbuf_free(buf);
	ASSERT_PTR_NE(k2, NULL);
	ASSERT_INT_EQ(sshkey_equal(k1, k2), 1);
	sshkey_free(k2);
	TEST_DONE();

	TEST_START("parse ECDSA from new-format w/ passphrase");
	buf = load_file("ecdsa_n_pw");
	ASSERT_INT_EQ(sshkey_parse_private_fileblob(buf,
	    (const char *)sshbuf_ptr(pw), &k2, NULL), 0);
	sshbuf_free(buf);
	ASSERT_PTR_NE(k2, NULL);
	ASSERT_INT_EQ(sshkey_equal(k1, k2), 1);
	sshkey_free(k2);
	TEST_DONE();

	TEST_START("load ECDSA from public");
	ASSERT_INT_EQ(sshkey_load_public(test_data_file("ecdsa_1.pub"), &k2,
	    NULL), 0);
	ASSERT_PTR_NE(k2, NULL);
	ASSERT_INT_EQ(sshkey_equal(k1, k2), 1);
	sshkey_free(k2);
	TEST_DONE();

	TEST_START("load ECDSA cert");
	ASSERT_INT_EQ(sshkey_load_cert(test_data_file("ecdsa_1"), &k2), 0);
	ASSERT_PTR_NE(k2, NULL);
	ASSERT_INT_EQ(k2->type, KEY_ECDSA_CERT);
	ASSERT_INT_EQ(sshkey_equal(k1, k2), 0);
	ASSERT_INT_EQ(sshkey_equal_public(k1, k2), 1);
	TEST_DONE();

	TEST_START("ECDSA key hex fingerprint");
	buf = load_text_file("ecdsa_1.fp");
	cp = sshkey_fingerprint(k1, SSH_DIGEST_SHA256, SSH_FP_BASE64);
	ASSERT_PTR_NE(cp, NULL);
	ASSERT_STRING_EQ(cp, (const char *)sshbuf_ptr(buf));
	sshbuf_free(buf);
	free(cp);
	TEST_DONE();

	TEST_START("ECDSA cert hex fingerprint");
	buf = load_text_file("ecdsa_1-cert.fp");
	cp = sshkey_fingerprint(k2, SSH_DIGEST_SHA256, SSH_FP_BASE64);
	ASSERT_PTR_NE(cp, NULL);
	ASSERT_STRING_EQ(cp, (const char *)sshbuf_ptr(buf));
	sshbuf_free(buf);
	free(cp);
	sshkey_free(k2);
	TEST_DONE();

	TEST_START("ECDSA key bubblebabble fingerprint");
	buf = load_text_file("ecdsa_1.fp.bb");
	cp = sshkey_fingerprint(k1, SSH_DIGEST_SHA1, SSH_FP_BUBBLEBABBLE);
	ASSERT_PTR_NE(cp, NULL);
	ASSERT_STRING_EQ(cp, (const char *)sshbuf_ptr(buf));
	sshbuf_free(buf);
	free(cp);
	TEST_DONE();

	sshkey_free(k1);
#endif /* WITH_OPENSSL */

	TEST_START("parse Ed25519 from private");
	buf = load_file("ed25519_1");
	ASSERT_INT_EQ(sshkey_parse_private_fileblob(buf, "", &k1, NULL), 0);
	sshbuf_free(buf);
	ASSERT_PTR_NE(k1, NULL);
	ASSERT_INT_EQ(k1->type, KEY_ED25519);
	/* XXX check key contents */
	TEST_DONE();

	TEST_START("parse Ed25519 from private w/ passphrase");
	buf = load_file("ed25519_1_pw");
	ASSERT_INT_EQ(sshkey_parse_private_fileblob(buf,
	    (const char *)sshbuf_ptr(pw), &k2, NULL), 0);
	sshbuf_free(buf);
	ASSERT_PTR_NE(k2, NULL);
	ASSERT_INT_EQ(sshkey_equal(k1, k2), 1);
	sshkey_free(k2);
	TEST_DONE();

	TEST_START("load Ed25519 from public");
	ASSERT_INT_EQ(sshkey_load_public(test_data_file("ed25519_1.pub"), &k2,
	    NULL), 0);
	ASSERT_PTR_NE(k2, NULL);
	ASSERT_INT_EQ(sshkey_equal(k1, k2), 1);
	sshkey_free(k2);
	TEST_DONE();

	TEST_START("load Ed25519 cert");
	ASSERT_INT_EQ(sshkey_load_cert(test_data_file("ed25519_1"), &k2), 0);
	ASSERT_PTR_NE(k2, NULL);
	ASSERT_INT_EQ(k2->type, KEY_ED25519_CERT);
	ASSERT_INT_EQ(sshkey_equal(k1, k2), 0);
	ASSERT_INT_EQ(sshkey_equal_public(k1, k2), 1);
	TEST_DONE();

	TEST_START("Ed25519 key hex fingerprint");
	buf = load_text_file("ed25519_1.fp");
	cp = sshkey_fingerprint(k1, SSH_DIGEST_SHA256, SSH_FP_BASE64);
	ASSERT_PTR_NE(cp, NULL);
	ASSERT_STRING_EQ(cp, (const char *)sshbuf_ptr(buf));
	sshbuf_free(buf);
	free(cp);
	TEST_DONE();

	TEST_START("Ed25519 cert hex fingerprint");
	buf = load_text_file("ed25519_1-cert.fp");
	cp = sshkey_fingerprint(k2, SSH_DIGEST_SHA256, SSH_FP_BASE64);
	ASSERT_PTR_NE(cp, NULL);
	ASSERT_STRING_EQ(cp, (const char *)sshbuf_ptr(buf));
	sshbuf_free(buf);
	free(cp);
	sshkey_free(k2);
	TEST_DONE();

	TEST_START("Ed25519 key bubblebabble fingerprint");
	buf = load_text_file("ed25519_1.fp.bb");
	cp = sshkey_fingerprint(k1, SSH_DIGEST_SHA1, SSH_FP_BUBBLEBABBLE);
	ASSERT_PTR_NE(cp, NULL);
	ASSERT_STRING_EQ(cp, (const char *)sshbuf_ptr(buf));
	sshbuf_free(buf);
	free(cp);
	TEST_DONE();

	sshkey_free(k1);

	TEST_START("parse MLDSA44-ED25519 from private");
	buf = load_file("mldsa44_ed25519_1");
	ASSERT_INT_EQ(sshkey_parse_private_fileblob(buf, "", &k1, NULL), 0);
	sshbuf_free(buf);
	ASSERT_PTR_NE(k1, NULL);
	ASSERT_INT_EQ(k1->type, KEY_MLDSA44_ED25519);
	TEST_DONE();

	TEST_START("parse MLDSA44-ED25519 from private w/ passphrase");
	buf = load_file("mldsa44_ed25519_1_pw");
	ASSERT_INT_EQ(sshkey_parse_private_fileblob(buf,
	    (const char *)sshbuf_ptr(pw), &k2, NULL), 0);
	sshbuf_free(buf);
	ASSERT_PTR_NE(k2, NULL);
	ASSERT_INT_EQ(sshkey_equal(k1, k2), 1);
	sshkey_free(k2);
	TEST_DONE();

	TEST_START("load MLDSA44-ED25519 from public");
	ASSERT_INT_EQ(sshkey_load_public(
	    test_data_file("mldsa44_ed25519_1.pub"), &k2, NULL), 0);
	ASSERT_PTR_NE(k2, NULL);
	ASSERT_INT_EQ(sshkey_equal(k1, k2), 1);
	sshkey_free(k2);
	TEST_DONE();

	TEST_START("load MLDSA44-ED25519 cert");
	ASSERT_INT_EQ(sshkey_load_cert(
	    test_data_file("mldsa44_ed25519_1"), &k2), 0);
	ASSERT_PTR_NE(k2, NULL);
	ASSERT_INT_EQ(k2->type, KEY_MLDSA44_ED25519_CERT);
	ASSERT_INT_EQ(sshkey_equal(k1, k2), 0);
	ASSERT_INT_EQ(sshkey_equal_public(k1, k2), 1);
	TEST_DONE();

	TEST_START("MLDSA44-ED25519 key hex fingerprint");
	buf = load_text_file("mldsa44_ed25519_1.fp");
	cp = sshkey_fingerprint(k1, SSH_DIGEST_SHA256, SSH_FP_BASE64);
	ASSERT_PTR_NE(cp, NULL);
	ASSERT_STRING_EQ(cp, (const char *)sshbuf_ptr(buf));
	sshbuf_free(buf);
	free(cp);
	TEST_DONE();

	TEST_START("MLDSA44-ED25519 cert hex fingerprint");
	buf = load_text_file("mldsa44_ed25519_1-cert.fp");
	cp = sshkey_fingerprint(k2, SSH_DIGEST_SHA256, SSH_FP_BASE64);
	ASSERT_PTR_NE(cp, NULL);
	ASSERT_STRING_EQ(cp, (const char *)sshbuf_ptr(buf));
	sshbuf_free(buf);
	free(cp);
	sshkey_free(k2);
	TEST_DONE();

	TEST_START("MLDSA44-ED25519 key bubblebabble fingerprint");
	buf = load_text_file("mldsa44_ed25519_1.fp.bb");
	cp = sshkey_fingerprint(k1, SSH_DIGEST_SHA1, SSH_FP_BUBBLEBABBLE);
	ASSERT_PTR_NE(cp, NULL);
	ASSERT_STRING_EQ(cp, (const char *)sshbuf_ptr(buf));
	sshbuf_free(buf);
	free(cp);
	TEST_DONE();

	sshkey_free(k1);

#ifdef WITH_OPENSSL
	TEST_START("parse MLDSA87-P384 from private");
	buf = load_file("mldsa87_p384_1");
	ASSERT_INT_EQ(sshkey_parse_private_fileblob(buf, "", &k1, NULL), 0);
	sshbuf_free(buf);
	ASSERT_PTR_NE(k1, NULL);
	ASSERT_INT_EQ(k1->type, KEY_MLDSA87_P384);
	TEST_DONE();

	TEST_START("parse MLDSA87-P384 from private w/ passphrase");
	buf = load_file("mldsa87_p384_1_pw");
	ASSERT_INT_EQ(sshkey_parse_private_fileblob(buf,
	    (const char *)sshbuf_ptr(pw), &k2, NULL), 0);
	sshbuf_free(buf);
	ASSERT_PTR_NE(k2, NULL);
	ASSERT_INT_EQ(sshkey_equal(k1, k2), 1);
	sshkey_free(k2);
	TEST_DONE();

	TEST_START("load MLDSA87-P384 from public");
	ASSERT_INT_EQ(sshkey_load_public(
	    test_data_file("mldsa87_p384_1.pub"), &k2, NULL), 0);
	ASSERT_PTR_NE(k2, NULL);
	ASSERT_INT_EQ(sshkey_equal(k1, k2), 1);
	sshkey_free(k2);
	TEST_DONE();

	TEST_START("load MLDSA87-P384 cert");
	ASSERT_INT_EQ(sshkey_load_cert(
	    test_data_file("mldsa87_p384_1"), &k2), 0);
	ASSERT_PTR_NE(k2, NULL);
	ASSERT_INT_EQ(k2->type, KEY_MLDSA87_P384_CERT);
	ASSERT_INT_EQ(sshkey_equal(k1, k2), 0);
	ASSERT_INT_EQ(sshkey_equal_public(k1, k2), 1);
	TEST_DONE();

	TEST_START("MLDSA87-P384 key hex fingerprint");
	buf = load_text_file("mldsa87_p384_1.fp");
	cp = sshkey_fingerprint(k1, SSH_DIGEST_SHA256, SSH_FP_BASE64);
	ASSERT_PTR_NE(cp, NULL);
	ASSERT_STRING_EQ(cp, (const char *)sshbuf_ptr(buf));
	sshbuf_free(buf);
	free(cp);
	TEST_DONE();

	TEST_START("MLDSA87-P384 cert hex fingerprint");
	buf = load_text_file("mldsa87_p384_1-cert.fp");
	cp = sshkey_fingerprint(k2, SSH_DIGEST_SHA256, SSH_FP_BASE64);
	ASSERT_PTR_NE(cp, NULL);
	ASSERT_STRING_EQ(cp, (const char *)sshbuf_ptr(buf));
	sshbuf_free(buf);
	free(cp);
	sshkey_free(k2);
	TEST_DONE();

	TEST_START("MLDSA87-P384 key bubblebabble fingerprint");
	buf = load_text_file("mldsa87_p384_1.fp.bb");
	cp = sshkey_fingerprint(k1, SSH_DIGEST_SHA1, SSH_FP_BUBBLEBABBLE);
	ASSERT_PTR_NE(cp, NULL);
	ASSERT_STRING_EQ(cp, (const char *)sshbuf_ptr(buf));
	sshbuf_free(buf);
	free(cp);
	TEST_DONE();

	sshkey_free(k1);
#endif /* WITH_OPENSSL */

#ifdef ENABLE_SK
#if defined(WITH_OPENSSL)
	TEST_START("parse ECDSA-SK from private");
	buf = load_file("ecdsa_sk1");
	ASSERT_INT_EQ(sshkey_parse_private_fileblob(buf, "", &k1, NULL), 0);
	sshbuf_free(buf);
	ASSERT_PTR_NE(k1, NULL);
	ASSERT_INT_EQ(k1->type, KEY_ECDSA_P256_SK);
	ASSERT_INT_EQ(k1->sk_credprotect, SSH_SK_CRED_PROTECT_NONE);
	ASSERT_SIZE_T_EQ(sshbuf_len(k1->sk_reserved), 0);
	TEST_DONE();

	TEST_START("parse ECDSA-SK from private w/ passphrase");
	buf = load_file("ecdsa_sk1_pw");
	ASSERT_INT_EQ(sshkey_parse_private_fileblob(buf,
	    (const char *)sshbuf_ptr(pw), &k2, NULL), 0);
	sshbuf_free(buf);
	ASSERT_PTR_NE(k2, NULL);
	ASSERT_INT_EQ(sshkey_equal(k1, k2), 1);
	sshkey_free(k2);
	TEST_DONE();

	TEST_START("load ECDSA-SK from public");
	ASSERT_INT_EQ(sshkey_load_public(test_data_file("ecdsa_sk1.pub"), &k2,
	    NULL), 0);
	ASSERT_PTR_NE(k2, NULL);
	ASSERT_INT_EQ(sshkey_equal(k1, k2), 1);
	sshkey_free(k2);
	TEST_DONE();

	TEST_START("load ECDSA-SK cert");
	ASSERT_INT_EQ(sshkey_load_cert(test_data_file("ecdsa_sk1"), &k2), 0);
	ASSERT_PTR_NE(k2, NULL);
	ASSERT_INT_EQ(k2->type, KEY_ECDSA_P256_SK_CERT);
	ASSERT_INT_EQ(sshkey_equal(k1, k2), 0);
	ASSERT_INT_EQ(sshkey_equal_public(k1, k2), 1);
	TEST_DONE();

	TEST_START("ECDSA-SK key hex fingerprint");
	buf = load_text_file("ecdsa_sk1.fp");
	cp = sshkey_fingerprint(k1, SSH_DIGEST_SHA256, SSH_FP_BASE64);
	ASSERT_PTR_NE(cp, NULL);
	ASSERT_STRING_EQ(cp, (const char *)sshbuf_ptr(buf));
	sshbuf_free(buf);
	free(cp);
	TEST_DONE();

	TEST_START("ECDSA-SK cert hex fingerprint");
	buf = load_text_file("ecdsa_sk1-cert.fp");
	cp = sshkey_fingerprint(k2, SSH_DIGEST_SHA256, SSH_FP_BASE64);
	ASSERT_PTR_NE(cp, NULL);
	ASSERT_STRING_EQ(cp, (const char *)sshbuf_ptr(buf));
	sshbuf_free(buf);
	free(cp);
	sshkey_free(k2);
	TEST_DONE();

	TEST_START("ECDSA-SK key bubblebabble fingerprint");
	buf = load_text_file("ecdsa_sk1.fp.bb");
	cp = sshkey_fingerprint(k1, SSH_DIGEST_SHA1, SSH_FP_BUBBLEBABBLE);
	ASSERT_PTR_NE(cp, NULL);
	ASSERT_STRING_EQ(cp, (const char *)sshbuf_ptr(buf));
	sshbuf_free(buf);
	free(cp);
	TEST_DONE();

	sshkey_free(k1);

	TEST_START("parse ECDSA384-SK from private");
	buf = load_file("ecdsa384_sk1");
	ASSERT_INT_EQ(sshkey_parse_private_fileblob(buf, "", &k1, NULL), 0);
	sshbuf_free(buf);
	ASSERT_PTR_NE(k1, NULL);
	ASSERT_INT_EQ(k1->type, KEY_ECDSA_P384_SK);
	ASSERT_INT_EQ(k1->sk_credprotect, SSH_SK_CRED_PROTECT_NONE);
	ASSERT_SIZE_T_EQ(sshbuf_len(k1->sk_reserved), 0);
	TEST_DONE();

	TEST_START("parse ECDSA384-SK from private w/ passphrase");
	buf = load_file("ecdsa384_sk1_pw");
	ASSERT_INT_EQ(sshkey_parse_private_fileblob(buf,
	    (const char *)sshbuf_ptr(pw), &k2, NULL), 0);
	sshbuf_free(buf);
	ASSERT_PTR_NE(k2, NULL);
	ASSERT_INT_EQ(sshkey_equal(k1, k2), 1);
	sshkey_free(k2);
	TEST_DONE();

	TEST_START("load ECDSA384-SK from public");
	ASSERT_INT_EQ(sshkey_load_public(test_data_file("ecdsa384_sk1.pub"),
	    &k2, NULL), 0);
	ASSERT_PTR_NE(k2, NULL);
	ASSERT_INT_EQ(sshkey_equal(k1, k2), 1);
	sshkey_free(k2);
	TEST_DONE();

	TEST_START("load ECDSA384-SK cert");
	ASSERT_INT_EQ(sshkey_load_cert(test_data_file("ecdsa384_sk1"),
	    &k2), 0);
	ASSERT_PTR_NE(k2, NULL);
	ASSERT_INT_EQ(k2->type, KEY_ECDSA_P384_SK_CERT);
	ASSERT_INT_EQ(sshkey_equal(k1, k2), 0);
	ASSERT_INT_EQ(sshkey_equal_public(k1, k2), 1);
	TEST_DONE();

	TEST_START("ECDSA384-SK key fingerprint");
	buf = load_text_file("ecdsa384_sk1.fp");
	cp = sshkey_fingerprint(k1, SSH_DIGEST_SHA256, SSH_FP_BASE64);
	ASSERT_PTR_NE(cp, NULL);
	ASSERT_STRING_EQ(cp, (const char *)sshbuf_ptr(buf));
	sshbuf_free(buf);
	free(cp);
	TEST_DONE();

	TEST_START("ECDSA384-SK cert fingerprint");
	buf = load_text_file("ecdsa384_sk1-cert.fp");
	cp = sshkey_fingerprint(k2, SSH_DIGEST_SHA256, SSH_FP_BASE64);
	ASSERT_PTR_NE(cp, NULL);
	ASSERT_STRING_EQ(cp, (const char *)sshbuf_ptr(buf));
	sshbuf_free(buf);
	free(cp);
	sshkey_free(k2);
	TEST_DONE();

	TEST_START("ECDSA384-SK key bubblebabble fingerprint");
	buf = load_text_file("ecdsa384_sk1.fp.bb");
	cp = sshkey_fingerprint(k1, SSH_DIGEST_SHA1, SSH_FP_BUBBLEBABBLE);
	ASSERT_PTR_NE(cp, NULL);
	ASSERT_STRING_EQ(cp, (const char *)sshbuf_ptr(buf));
	sshbuf_free(buf);
	free(cp);
	TEST_DONE();

	sshkey_free(k1);
#endif

	TEST_START("parse Ed25519-SK from private");
	buf = load_file("ed25519_sk1");
	ASSERT_INT_EQ(sshkey_parse_private_fileblob(buf, "", &k1, NULL), 0);
	sshbuf_free(buf);
	ASSERT_PTR_NE(k1, NULL);
	ASSERT_INT_EQ(k1->type, KEY_ED25519_SK);
	ASSERT_INT_EQ(k1->sk_credprotect, SSH_SK_CRED_PROTECT_NONE);
	ASSERT_SIZE_T_EQ(sshbuf_len(k1->sk_reserved), 0);
	/* XXX check key contents */
	TEST_DONE();

	TEST_START("parse Ed25519-SK from private w/ passphrase");
	buf = load_file("ed25519_sk1_pw");
	ASSERT_INT_EQ(sshkey_parse_private_fileblob(buf,
	    (const char *)sshbuf_ptr(pw), &k2, NULL), 0);
	sshbuf_free(buf);
	ASSERT_PTR_NE(k2, NULL);
	ASSERT_INT_EQ(sshkey_equal(k1, k2), 1);
	sshkey_free(k2);
	TEST_DONE();

	TEST_START("load Ed25519-SK from public");
	ASSERT_INT_EQ(sshkey_load_public(test_data_file("ed25519_sk1.pub"),
	    &k2, NULL), 0);
	ASSERT_PTR_NE(k2, NULL);
	ASSERT_INT_EQ(sshkey_equal(k1, k2), 1);
	sshkey_free(k2);
	TEST_DONE();

	TEST_START("load Ed25519-SK cert");
	ASSERT_INT_EQ(sshkey_load_cert(test_data_file("ed25519_sk1"), &k2), 0);
	ASSERT_PTR_NE(k2, NULL);
	ASSERT_INT_EQ(k2->type, KEY_ED25519_SK_CERT);
	ASSERT_INT_EQ(sshkey_equal(k1, k2), 0);
	ASSERT_INT_EQ(sshkey_equal_public(k1, k2), 1);
	TEST_DONE();

	TEST_START("Ed25519-SK key hex fingerprint");
	buf = load_text_file("ed25519_sk1.fp");
	cp = sshkey_fingerprint(k1, SSH_DIGEST_SHA256, SSH_FP_BASE64);
	ASSERT_PTR_NE(cp, NULL);
	ASSERT_STRING_EQ(cp, (const char *)sshbuf_ptr(buf));
	sshbuf_free(buf);
	free(cp);
	TEST_DONE();

	TEST_START("Ed25519-SK cert hex fingerprint");
	buf = load_text_file("ed25519_sk1-cert.fp");
	cp = sshkey_fingerprint(k2, SSH_DIGEST_SHA256, SSH_FP_BASE64);
	ASSERT_PTR_NE(cp, NULL);
	ASSERT_STRING_EQ(cp, (const char *)sshbuf_ptr(buf));
	sshbuf_free(buf);
	free(cp);
	sshkey_free(k2);
	TEST_DONE();

	TEST_START("Ed25519-SK key bubblebabble fingerprint");
	buf = load_text_file("ed25519_sk1.fp.bb");
	cp = sshkey_fingerprint(k1, SSH_DIGEST_SHA1, SSH_FP_BUBBLEBABBLE);
	ASSERT_PTR_NE(cp, NULL);
	ASSERT_STRING_EQ(cp, (const char *)sshbuf_ptr(buf));
	sshbuf_free(buf);
	free(cp);
	TEST_DONE();

	sk_credprotect_tests(k1);

	sshkey_free(k1);
#endif /* ENABLE_SK */

	sshbuf_free(pw);

}
