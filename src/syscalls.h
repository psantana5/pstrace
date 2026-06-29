#ifndef SYSCALLS_H
#define SYSCALLS_H

#define MAX_ARGS 6

enum arg_type {
	ARG_NONE,
	ARG_INT,
	ARG_HEX,
	ARG_OCT,
	ARG_STR,
	ARG_FD,
	ARG_OFLAG,
	ARG_SIGNAL,
	ARG_ACCESS,
	ARG_MMAP_PROT,
	ARG_MMAP_FLAGS,
	ARG_CLONE_FLAGS,
	ARG_SOCK_DOMAIN,
	ARG_SOCK_TYPE,
};

struct syscall_info {
	long            nr;
	const char     *name;
	int             nargs;
	enum arg_type   args[MAX_ARGS];
};

const struct syscall_info *syscall_lookup(long nr);
const char                *errno_name(int err);

#endif
