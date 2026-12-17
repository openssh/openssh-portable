/*
 * Placed in the Public Domain.
 */

#include "includes.h"

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "atomicio.h"
#include "authfd.h"
#include "misc.h"
#include "sshbuf.h"
#include "ssherr.h"
#include "sshkey.h"
#include "xmalloc.h"

#define COMMENT_LEN	240000
#define INITIAL_REQS	550
#define POLL_ROUNDS	100
#define MAX_AGENT_REPLY	(256 * 1024)

static void
send_identities_requests(int sock, size_t count)
{
	static const u_char req[5] = {
		0, 0, 0, 1, SSH2_AGENTC_REQUEST_IDENTITIES
	};
	u_char *buf;
	size_t i, total;

	total = count * sizeof(req);
	buf = xmalloc(total);
	for (i = 0; i < count; i++)
		memcpy(buf + i * sizeof(req), req, sizeof(req));
	if (atomicio(vwrite, sock, buf, total) != total) {
		fprintf(stderr, "write %zu requests failed: %s\n",
		    count, strerror(errno));
		free(buf);
		exit(1);
	}
	free(buf);
}

static void
probe_second_client(int sock, int round)
{
	char **exts = NULL;
	int r;

	if ((r = ssh_agent_query_extensions(sock, &exts)) != 0) {
		fprintf(stderr,
		    "round %d: ssh_agent_query_extensions failed: %s\n",
		    round, ssh_err(r));
		exit(1);
	}
	stringlist_free(exts);
}

int
main(int argc, char **argv)
{
	struct sshkey *k = NULL;
	struct ssh_identitylist *idl = NULL;
	char *comment = NULL;
	u_char *reply = NULL;
	u_char hdr[4];
	int sock1 = -1, sock2 = -1, i, r;

	if (argc != 2) {
		fprintf(stderr, "usage: agent-poll sockpath\n");
		return 2;
	}

	if ((r = ssh_get_authentication_socket_path(argv[1], &sock1)) != 0 ||
	    (r = ssh_get_authentication_socket_path(argv[1], &sock2)) != 0) {
		fprintf(stderr, "connect agent failed: %s\n", ssh_err(r));
		return 1;
	}

	if ((r = sshkey_generate(KEY_ED25519, 0, &k)) != 0) {
		fprintf(stderr, "sshkey_generate failed: %s\n", ssh_err(r));
		return 1;
	}
	comment = xmalloc(COMMENT_LEN + 1);
	memset(comment, 'A', COMMENT_LEN);
	comment[COMMENT_LEN] = '\0';

	if ((r = ssh_add_identity_constrained(sock1, k, comment, 0, 0,
	    NULL, NULL, 0)) != 0) {
		fprintf(stderr, "ssh_add_identity_constrained failed: %s\n",
		    ssh_err(r));
		free(comment);
		sshkey_free(k);
		return 1;
	}
	free(comment);
	sshkey_free(k);

	/*
	 * Fill sock1 output near SSHBUF_SIZE_MAX - AGENT_MAX_LEN, then drive
	 * additional poll iterations while pinging sock2 in between so each
	 * pass re-enters prepare_poll().
	 */
	send_identities_requests(sock1, INITIAL_REQS);
	probe_second_client(sock2, -1);

	for (i = 0; i < POLL_ROUNDS; i++) {
		send_identities_requests(sock1, 1);
		probe_second_client(sock2, i);
	}
	ssh_close_authentication_socket(sock2);
	sock2 = -1;

	reply = xmalloc(MAX_AGENT_REPLY);
	for (i = 0; i < INITIAL_REQS + POLL_ROUNDS; i++) {
		u_int rlen;

		if (atomicio(read, sock1, hdr, sizeof(hdr)) != sizeof(hdr)) {
			fprintf(stderr, "reply %d header read failed: %s\n",
			    i, strerror(errno));
			free(reply);
			return 1;
		}
		rlen = PEEK_U32(hdr);
		if (rlen < 5 || rlen > MAX_AGENT_REPLY) {
			fprintf(stderr, "reply %d invalid length %u\n",
			    i, rlen);
			free(reply);
			return 1;
		}
		if (atomicio(read, sock1, reply, rlen) != rlen) {
			fprintf(stderr, "reply %d body read failed: %s\n",
			    i, strerror(errno));
			free(reply);
			return 1;
		}
		if (reply[0] != SSH2_AGENT_IDENTITIES_ANSWER ||
		    PEEK_U32(reply + 1) != 1 || rlen <= COMMENT_LEN) {
			fprintf(stderr,
			    "reply %d unexpected payload (type=%u len=%u)\n",
			    i, reply[0], rlen);
			free(reply);
			return 1;
		}
	}
	free(reply);

	/* Confirm POLLIN re-arms on sock1 once output drains. */
	if ((r = ssh_fetch_identitylist(sock1, &idl)) != 0 ||
	    idl->nkeys != 1 || strlen(idl->comments[0]) != COMMENT_LEN) {
		fprintf(stderr, "post-drain ssh_fetch_identitylist failed: %s\n",
		    r != 0 ? ssh_err(r) : "unexpected identity list");
		ssh_free_identitylist(idl);
		ssh_close_authentication_socket(sock1);
		return 1;
	}
	ssh_free_identitylist(idl);
	ssh_close_authentication_socket(sock1);
	return 0;
}
