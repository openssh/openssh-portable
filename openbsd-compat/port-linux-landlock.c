/*
 * Copyright (c) 2026 Prasanna Dabi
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

#ifdef LINUX_LANDLOCK

#include <sys/types.h>
#include <sys/prctl.h>
#include <sys/syscall.h>

#include <linux/landlock.h>

#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <unistd.h>

#include "log.h"
#include "port-linux.h"

/*
 * Prevent sftp-server from executing files, using TCP and interacting with
 * other processes, so that it is harder to escape restricted configurations
 * with a bug in it. Access to files is not limited otherwise.
 *
 * What is possible depends on the running kernel. We are no worse off than
 * without this if it supports only some of it or nothing at all.
 */
void
linux_landlock_sftp_server(void)
{
	struct landlock_ruleset_attr attr;
	struct landlock_path_beneath_attr root;
	int abi, fd = -1;

	abi = syscall(__NR_landlock_create_ruleset, NULL, 0,
	    LANDLOCK_CREATE_RULESET_VERSION);
	/* The first version doesn't allow any renames between directories */
	if (abi < 2) {
		debug_f("not supported by the kernel");
		return;
	}

	memset(&attr, 0, sizeof(attr));
	attr.handled_access_fs = LANDLOCK_ACCESS_FS_EXECUTE |
	    LANDLOCK_ACCESS_FS_REFER;
#ifdef LANDLOCK_ACCESS_NET_CONNECT_TCP
	if (abi >= 4) {
		attr.handled_access_net = LANDLOCK_ACCESS_NET_BIND_TCP |
		    LANDLOCK_ACCESS_NET_CONNECT_TCP;
	}
#endif
#ifdef LANDLOCK_SCOPE_SIGNAL
	if (abi >= 6) {
		attr.scoped = LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET |
		    LANDLOCK_SCOPE_SIGNAL;
	}
#endif
	if ((fd = syscall(__NR_landlock_create_ruleset, &attr,
	    sizeof(attr), 0)) == -1) {
		debug_f("create ruleset: %s", strerror(errno));
		return;
	}

	/* Renames between directories need to be allowed explicitly */
	memset(&root, 0, sizeof(root));
	root.allowed_access = LANDLOCK_ACCESS_FS_REFER;
	if ((root.parent_fd = open("/", O_PATH|O_CLOEXEC)) == -1) {
		debug_f("open root directory: %s", strerror(errno));
		goto out;
	}
	if (syscall(__NR_landlock_add_rule, fd, LANDLOCK_RULE_PATH_BENEATH,
	    &root, 0) == -1) {
		debug_f("add rule: %s", strerror(errno));
		goto out;
	}

	if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == -1 ||
	    syscall(__NR_landlock_restrict_self, fd, 0) == -1) {
		debug_f("restrict: %s", strerror(errno));
		goto out;
	}
	debug_f("restricted, version %d", abi);
 out:
	if (root.parent_fd != -1)
		close(root.parent_fd);
	close(fd);
}

#endif /* LINUX_LANDLOCK */
