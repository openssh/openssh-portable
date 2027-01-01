/*
 * Regress test for PKCS#11 provider certificate loading.
 *
 * Placed in the public domain.
 */

#include "includes.h"

#include <sys/types.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../test_helper/test_helper.h"

#include "sshkey.h"
#include "ssh-pkcs11.h"

#if defined(ENABLE_PKCS11) && defined(WITH_OPENSSL)
static void
free_provider_keys(struct sshkey **keys, char **labels, int nkeys)
{
	int i;

	for (i = 0; i < nkeys; i++) {
		sshkey_free(keys[i]);
		if (labels != NULL)
			free(labels[i]);
	}
	free(keys);
	free(labels);
}
#endif /* ENABLE_PKCS11 && WITH_OPENSSL */

void
tests(void)
{
#if defined(ENABLE_PKCS11) && defined(WITH_OPENSSL)
	const char *p11_path;
	char *prov;
	struct sshkey **keys = NULL;
	char **labels = NULL;
	int nkeys, i;

	p11_path = test_data_file("p11-dummy.so");

	TEST_START("pkcs11 fetch X.509 certs with labels");
	ASSERT_INT_EQ(pkcs11_init(0), 0);
	prov = strdup(p11_path);
	ASSERT_PTR_NE(prov, NULL);
	nkeys = pkcs11_add_provider(prov, NULL, &keys, &labels);
	ASSERT_INT_EQ(nkeys, 2);
	ASSERT_PTR_NE(keys, NULL);
	ASSERT_PTR_NE(labels, NULL);
	ASSERT_INT_EQ(keys[0]->type, KEY_ECDSA);
	ASSERT_INT_EQ(keys[1]->type, KEY_RSA);
	ASSERT_PTR_NE(strstr(labels[0], "p11-dummy-ec"), NULL);
	ASSERT_PTR_NE(strstr(labels[1], "p11-dummy-rsa"), NULL);
	free_provider_keys(keys, labels, nkeys);
	keys = NULL;
	labels = NULL;
	ASSERT_INT_EQ(pkcs11_del_provider(prov), 0);
	free(prov);
	pkcs11_terminate();
	TEST_DONE();

	TEST_START("pkcs11 fetch X.509 certs without labels");
	ASSERT_INT_EQ(pkcs11_init(0), 0);
	prov = strdup(p11_path);
	ASSERT_PTR_NE(prov, NULL);
	nkeys = pkcs11_add_provider(prov, NULL, &keys, NULL);
	ASSERT_INT_EQ(nkeys, 2);
	ASSERT_PTR_NE(keys, NULL);
	for (i = 0; i < nkeys; i++)
		sshkey_free(keys[i]);
	free(keys);
	ASSERT_INT_EQ(pkcs11_del_provider(prov), 0);
	free(prov);
	pkcs11_terminate();
	TEST_DONE();
#else
	TEST_START("pkcs11 unit tests disabled");
	TEST_DONE();
#endif /* ENABLE_PKCS11 && WITH_OPENSSL */
}

void
benchmarks(void)
{
	printf("no benchmarks\n");
}
