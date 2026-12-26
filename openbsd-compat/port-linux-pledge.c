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

/*
 * The parts of pledge(2) that can be implemented with Linux Landlock.
 */

#include "includes.h"

#if !defined(HAVE_PLEDGE) && defined(LINUX_LANDLOCK)

#include <sys/types.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>

#include <linux/landlock.h>

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "log.h"

#define ACCESS_READ	(LANDLOCK_ACCESS_FS_READ_FILE | \
			 LANDLOCK_ACCESS_FS_READ_DIR)
#define ACCESS_CREATE	(LANDLOCK_ACCESS_FS_MAKE_CHAR | \
			 LANDLOCK_ACCESS_FS_MAKE_DIR | \
			 LANDLOCK_ACCESS_FS_MAKE_REG | \
			 LANDLOCK_ACCESS_FS_MAKE_FIFO | \
			 LANDLOCK_ACCESS_FS_MAKE_BLOCK | \
			 LANDLOCK_ACCESS_FS_MAKE_SYM | \
			 LANDLOCK_ACCESS_FS_REMOVE_DIR | \
			 LANDLOCK_ACCESS_FS_REMOVE_FILE)

/* Shared libraries, their data and time zones may be loaded at any time */
static const char * const system_paths[] = {
	"/usr", "/lib", "/lib32", "/lib64", "/nix/store", "/gnu/store",
	"/etc/localtime", NULL
};

static int
promised(const char *promises, const char *name)
{
	size_t len = strlen(name);

	for (;;) {
		promises += strspn(promises, " ");
		if (*promises == '\0')
			return 0;
		if (strncmp(promises, name, len) == 0 &&
		    (promises[len] == ' ' || promises[len] == '\0'))
			return 1;
		promises += strcspn(promises, " ");
	}
}

/* Allow access to a path and everything below it, if it exists */
static void
allow_path(int ruleset, const char *path, uint64_t access)
{
	struct landlock_path_beneath_attr rule;
	struct stat st;

	if (access == 0)
		return;
	memset(&rule, 0, sizeof(rule));
	if ((rule.parent_fd = open(path, O_PATH|O_CLOEXEC)) == -1)
		return;
	/* Rights for directories are not accepted for other files */
	if (fstat(rule.parent_fd, &st) == 0 && !S_ISDIR(st.st_mode))
		access &= ~(uint64_t)LANDLOCK_ACCESS_FS_READ_DIR;
	rule.allowed_access = access;
	if (syscall(__NR_landlock_add_rule, ruleset,
	    LANDLOCK_RULE_PATH_BENEATH, &rule, 0) == -1)
		debug3_f("add rule for %s: %s", path, strerror(errno));
	close(rule.parent_fd);
}

/*
 * Restrict access to files, sockets and other processes to what is promised.
 *
 * This is not a complete pledge(2). Unexpected system calls still work and
 * a denied operation fails instead of killing the process. The restrictions
 * depend on the version of Landlock in the running kernel and there are none
 * if it doesn't support it, so this never fails.
 */
int
pledge(const char *promises, const char *execpromises)
{
	struct landlock_ruleset_attr attr;
	char path[PATH_MAX], *cp;
	int abi, fd, i, resolver;

	/* Unlike with pledge(2), executed programs would be restricted too */
	if (promises == NULL || promised(promises, "exec"))
		return 0;

	/* Version 1 doesn't allow any renames between directories */
	if ((abi = syscall(__NR_landlock_create_ruleset, NULL, 0,
	    LANDLOCK_CREATE_RULESET_VERSION)) < 2) {
		debug3_f("Landlock is not available");
		return 0;
	}

	/* The NSS modules in use decide what is needed to look up a name */
	resolver = promised(promises, "dns") || promised(promises, "getpw");

	memset(&attr, 0, sizeof(attr));
	attr.handled_access_fs = LANDLOCK_ACCESS_FS_EXECUTE |
	    LANDLOCK_ACCESS_FS_REFER;
	if (!promised(promises, "rpath"))
		attr.handled_access_fs |= ACCESS_READ;
	if (!promised(promises, "wpath")) {
		attr.handled_access_fs |= LANDLOCK_ACCESS_FS_WRITE_FILE;
#ifdef LANDLOCK_ACCESS_FS_TRUNCATE
		if (abi >= 3)
			attr.handled_access_fs |= LANDLOCK_ACCESS_FS_TRUNCATE;
#endif
	}
	if (!promised(promises, "cpath")) {
		attr.handled_access_fs |= ACCESS_CREATE;
		if (!promised(promises, "unix"))
			attr.handled_access_fs |= LANDLOCK_ACCESS_FS_MAKE_SOCK;
	}
	if (!resolver && !promised(promises, "inet")) {
#ifdef LANDLOCK_ACCESS_NET_CONNECT_TCP
		if (abi >= 4)
			attr.handled_access_net |=
			    LANDLOCK_ACCESS_NET_BIND_TCP |
			    LANDLOCK_ACCESS_NET_CONNECT_TCP;
#endif
#ifdef LANDLOCK_ACCESS_NET_CONNECT_SEND_UDP
		if (abi >= 10)
			attr.handled_access_net |=
			    LANDLOCK_ACCESS_NET_BIND_UDP |
			    LANDLOCK_ACCESS_NET_CONNECT_SEND_UDP;
#endif
	}
	if (!resolver && !promised(promises, "unix")) {
#ifdef LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET
		if (abi >= 6)
			attr.scoped |= LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET;
#endif
#ifdef LANDLOCK_ACCESS_FS_RESOLVE_UNIX
		if (abi >= 9)
			attr.handled_access_fs |=
			    LANDLOCK_ACCESS_FS_RESOLVE_UNIX;
#endif
	}
#ifdef LANDLOCK_SCOPE_SIGNAL
	if (abi >= 6 && !promised(promises, "proc"))
		attr.scoped |= LANDLOCK_SCOPE_SIGNAL;
#endif

	if ((fd = syscall(__NR_landlock_create_ruleset, &attr, sizeof(attr),
	    0)) == -1) {
		debug3_f("create ruleset: %s", strerror(errno));
		return 0;
	}

	/* Renames between directories are denied unless explicitly allowed */
	if (promised(promises, "cpath"))
		allow_path(fd, "/", LANDLOCK_ACCESS_FS_REFER);
	if (attr.handled_access_fs & LANDLOCK_ACCESS_FS_READ_FILE) {
		for (i = 0; system_paths[i] != NULL; i++)
			allow_path(fd, system_paths[i], ACCESS_READ);
		if (resolver) {
			allow_path(fd, "/etc", ACCESS_READ);
			/* May be a link to a file that is replaced later */
			if (realpath("/etc/resolv.conf", path) != NULL &&
			    (cp = strrchr(path, '/')) != NULL && cp != path) {
				*cp = '\0';
				allow_path(fd, path, ACCESS_READ);
			}
		}
	}
	allow_path(fd, _PATH_DEVNULL, attr.handled_access_fs &
	    (LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_WRITE_FILE));
	if (promised(promises, "tty")) {
		allow_path(fd, _PATH_TTY, attr.handled_access_fs &
		    (LANDLOCK_ACCESS_FS_READ_FILE |
		    LANDLOCK_ACCESS_FS_WRITE_FILE));
	}
#ifdef LANDLOCK_ACCESS_FS_RESOLVE_UNIX
	/* For syslog(3) */
	if (attr.handled_access_fs & LANDLOCK_ACCESS_FS_RESOLVE_UNIX)
		allow_path(fd, "/dev/log", LANDLOCK_ACCESS_FS_RESOLVE_UNIX);
#endif

	if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == -1 ||
	    syscall(__NR_landlock_restrict_self, fd, 0) == -1)
		debug3_f("restrict: %s", strerror(errno));
	else
		debug3_f("\"%s\", Landlock version %d", promises, abi);
	close(fd);
	return 0;
}

#endif /* !HAVE_PLEDGE && LINUX_LANDLOCK */
