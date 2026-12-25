/*
 * Copyright (c) 2026 Ievgen Bondarenko <hi@ibondarenko.com>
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

#include "includes.h"

#include <stdio.h>
#include <stdlib.h>

#if defined(HAVE_PLEDGE) || !defined(LINUX_LANDLOCK)
int
main(void)
{
	return 0;	/* nothing to test */
}
#else

#include <sys/types.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>

#include <linux/landlock.h>
#include <netinet/in.h>

#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <unistd.h>

#define CAN_READ	0x01	/* read a file */
#define CAN_WRITE	0x02	/* write to an existing file */
#define CAN_CREATE	0x04	/* create and remove a directory */
#define CAN_RENAME	0x08	/* move a file to another directory */
#define CAN_EXEC	0x10	/* execute a program */
#define CAN_ETC		0x20	/* read a file that the resolver needs */
#define CAN_BIND	0x40	/* bind a TCP socket */
#define CAN_ALL		0x7f

static const struct {
	const char *promises;
	int expected;
} tests[] = {
	{ "stdio proc tty", 0 },
	{ "stdio unix proc tty", 0 },
	{ "stdio inet dns", CAN_ETC|CAN_BIND },
	{ "stdio cpath inet dns", CAN_CREATE|CAN_RENAME|CAN_ETC|CAN_BIND },
	{ "stdio rpath", CAN_READ|CAN_ETC },
	{ "stdio rpath wpath cpath inet", CAN_ALL & ~CAN_EXEC },
	{ "stdio proc exec", CAN_ALL },	/* restrictions would be inherited */
	{ NULL, 0 }
};

static char dir[] = "/tmp/pledgetest.XXXXXXXXXX";

static void
fail(const char *msg)
{
	fprintf(stderr, "pledgetest: %s: %s\n", msg, strerror(errno));
	exit(1);
}

static int
can_open(const char *path, int flags)
{
	return open(path, flags) != -1 || errno != EACCES;
}

static int
can_bind(void)
{
	struct sockaddr_in sin;
	int s;

	if ((s = socket(AF_INET, SOCK_STREAM, 0)) == -1)
		return 0;
	memset(&sin, 0, sizeof(sin));
	sin.sin_family = AF_INET;
	sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	return bind(s, (struct sockaddr *)&sin, sizeof(sin)) == 0;
}

static int
can_exec(void)
{
	pid_t pid;
	int status;

	if ((pid = fork()) == 0) {
		execl("/bin/sh", "sh", "-c", "exit 0", (char *)NULL);
		_exit(1);
	}
	return waitpid(pid, &status, 0) == pid && status == 0;
}

/* Returns what is possible with the promises, or -1 if pledge() failed */
static int
run(const char *promises)
{
	int ret = 0;

	/* Make sure that open files and later calls still work */
	if (pledge("stdio rpath wpath cpath inet dns unix proc exec",
	    NULL) == -1 || pledge(promises, NULL) == -1 ||
	    pledge(promises, NULL) == -1)
		return -1;
	if (can_open("file", O_RDONLY))
		ret |= CAN_READ;
	if (can_open("file", O_WRONLY))
		ret |= CAN_WRITE;
	if (mkdir("new", 0700) == 0 && rmdir("new") == 0)
		ret |= CAN_CREATE;
	if (rename("file", "sub/file") == 0 && rename("sub/file", "file") == 0)
		ret |= CAN_RENAME;
	if (can_exec())
		ret |= CAN_EXEC;
	if (can_open("/etc/passwd", O_RDONLY))
		ret |= CAN_ETC;
	if (can_bind())
		ret |= CAN_BIND;
	return ret;
}

int
main(void)
{
	int abi, fd = -1, i, ret, status, ignore = 0;
	pid_t pid;

	/* The tests don't make sense without support in the running kernel */
	if ((abi = syscall(__NR_landlock_create_ruleset, NULL, 0,
	    LANDLOCK_CREATE_RULESET_VERSION)) < 2)
		return 0;
#ifdef LANDLOCK_ACCESS_NET_BIND_TCP
	if (abi < 4)
#endif
		ignore = CAN_BIND;

	if (mkdtemp(dir) == NULL || chdir(dir) == -1 ||
	    mkdir("sub", 0700) == -1 ||
	    (fd = open("file", O_WRONLY|O_CREAT, 0600)) == -1)
		fail("setup");
	close(fd);

	for (i = ret = 0; tests[i].promises != NULL; i++) {
		if ((pid = fork()) == -1)
			fail("fork");
		if (pid == 0)
			_exit(run(tests[i].promises));
		if (waitpid(pid, &status, 0) == -1)
			fail("waitpid");
		if (!WIFEXITED(status) || ((WEXITSTATUS(status) ^
		    tests[i].expected) & ~ignore) != 0) {
			fprintf(stderr, "pledgetest: \"%s\": status 0x%x, "
			    "expected 0x%x\n", tests[i].promises,
			    WEXITSTATUS(status), tests[i].expected);
			ret = 1;
		}
	}

	if (unlink("file") == -1 || rmdir("sub") == -1 || rmdir(dir) == -1)
		fail("cleanup");
	return ret;
}
#endif
