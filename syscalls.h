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

struct flag_def {
	unsigned long   value;
	const char     *name;
};

const struct syscall_info *syscall_lookup(long nr);
const char                *errno_name(int err);

extern const struct flag_def  open_flags[];
extern const int              open_flags_n;
extern const struct flag_def  mmap_prot[];
extern const int              mmap_prot_n;
extern const struct flag_def  mmap_flags[];
extern const int              mmap_flags_n;
extern const struct flag_def  signal_names[];
extern const int              signal_names_n;
extern const struct flag_def  access_modes[];
extern const int              access_modes_n;
extern const struct flag_def  sock_domains[];
extern const int              sock_domains_n;
extern const struct flag_def  sock_types[];
extern const int              sock_types_n;
extern const struct flag_def  clone_flags[];
extern const int              clone_flags_n;

#endif
