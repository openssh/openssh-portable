#	$OpenBSD$

PROG=test_pkcs11
SRCS=tests.c

# From usr.bin/ssh
SRCS+=sshbuf-getput-basic.c sshbuf-getput-crypto.c sshbuf-misc.c sshbuf.c
SRCS+=sshbuf-io.c atomicio.c sshkey.c authfile.c cipher.c log.c ssh-rsa.c
SRCS+=ssh-ecdsa.c ssh-ed25519.c mac.c umac.c umac128.c hmac.c misc.c
SRCS+=ssherr.c uidswap.c cleanup.c xmalloc.c match.c krl.c fatal.c
SRCS+=addr.c addrmatch.c bitmap.c packet.c dispatch.c compat.c canohost.c
SRCS+=cipher-chachapoly.c chacha.c poly1305.c ssh-ecdsa-sk.c ssh-sk.c
SRCS+=ssh-ed25519-sk.c sk-usbhid.c ssh-sk-client.c ssh-pkcs11.c
SRCS+=utf8.c ssherr-libcrypto.c
SRCS+=libcrux-mlkem-mldsa.c ssh-mldsa-eddsa.c ssh-mldsa-ecdsa.c

REGRESS_TARGETS=run-regress-${PROG}

OPENSSL?=	yes
.if (${OPENSSL:L} == "yes")
SRCS+=digest-openssl.c ed25519-openssl.c
CFLAGS+=-DENABLE_PKCS11
P11_DUMMY=p11-dummy.so
CLEANFILES+=${P11_DUMMY} p11-dummy.o

${P11_DUMMY}: ${.CURDIR}/p11-dummy.c
	${CC} ${CFLAGS} ${CPPFLAGS} -fPIC -shared -o $@ ${.CURDIR}/p11-dummy.c

run-regress-${PROG}: ${PROG} ${P11_DUMMY}
	env ${TEST_ENV} ./${PROG} -d ${.OBJDIR} ${UNITTEST_ARGS}
.else
SRCS+=digest-libc.c ed25519.c

run-regress-${PROG}: ${PROG}
	env ${TEST_ENV} ./${PROG} ${UNITTEST_ARGS}
.endif

.include <bsd.regress.mk>
