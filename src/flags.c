#include "flags.h"

const struct flag_def open_flags[] = {
	{ 0, "O_RDONLY" },
	{ 01, "O_WRONLY" },
	{ 02, "O_RDWR" },
	{ 0100, "O_CREAT" },
	{ 0200, "O_EXCL" },
	{ 0400, "O_NOCTTY" },
	{ 01000, "O_TRUNC" },
	{ 02000, "O_APPEND" },
	{ 04000, "O_NONBLOCK" },
	{ 010000, "O_DSYNC" },
	{ 020000, "O_DIRECT" },
	{ 040000, "O_LARGEFILE" },
	{ 0100000, "O_DIRECTORY" },
	{ 0200000, "O_NOFOLLOW" },
	{ 0400000, "O_NOATIME" },
	{ 02000000, "O_CLOEXEC" },
	{ 010000000, "O_PATH" },
	{ 020000000, "O_TMPFILE" },
};
const int open_flags_n = sizeof(open_flags) / sizeof(open_flags[0]);

const struct flag_def mmap_prot[] = {
	{ 0x1, "PROT_READ" },
	{ 0x2, "PROT_WRITE" },
	{ 0x4, "PROT_EXEC" },
	{ 0x0, "PROT_NONE" },
};
const int mmap_prot_n = sizeof(mmap_prot) / sizeof(mmap_prot[0]);

const struct flag_def mmap_flags[] = {
	{ 0x01, "MAP_SHARED" },
	{ 0x02, "MAP_PRIVATE" },
	{ 0x10, "MAP_FIXED" },
	{ 0x20, "MAP_ANONYMOUS" },
	{ 0x40, "MAP_32BIT" },
	{ 0x100, "MAP_GROWSDOWN" },
	{ 0x800, "MAP_DENYWRITE" },
	{ 0x1000, "MAP_EXECUTABLE" },
	{ 0x2000, "MAP_LOCKED" },
	{ 0x4000, "MAP_NORESERVE" },
	{ 0x8000, "MAP_POPULATE" },
	{ 0x10000, "MAP_NONBLOCK" },
	{ 0x20000, "MAP_STACK" },
	{ 0x40000, "MAP_HUGETLB" },
	{ 0x80000, "MAP_SYNC" },
	{ 0x100000, "MAP_FIXED_NOREPLACE" },
};
const int mmap_flags_n = sizeof(mmap_flags) / sizeof(mmap_flags[0]);

const struct flag_def signal_names[] = {
	{ 1, "SIGHUP" },    { 2, "SIGINT" },    { 3, "SIGQUIT" },
	{ 4, "SIGILL" },    { 5, "SIGTRAP" },   { 6, "SIGABRT" },
	{ 7, "SIGBUS" },    { 8, "SIGFPE" },    { 9, "SIGKILL" },
	{ 10, "SIGUSR1" },  { 11, "SIGSEGV" },  { 12, "SIGUSR2" },
	{ 13, "SIGPIPE" },  { 14, "SIGALRM" },  { 15, "SIGTERM" },
	{ 16, "SIGSTKFLT" },{ 17, "SIGCHLD" },  { 18, "SIGCONT" },
	{ 19, "SIGSTOP" },  { 20, "SIGTSTP" },  { 21, "SIGTTIN" },
	{ 22, "SIGTTOU" },  { 23, "SIGURG" },   { 24, "SIGXCPU" },
	{ 25, "SIGXFSZ" },  { 26, "SIGVTALRM" },{ 27, "SIGPROF" },
	{ 28, "SIGWINCH" }, { 29, "SIGIO" },    { 30, "SIGPWR" },
	{ 31, "SIGSYS" },
};
const int signal_names_n = sizeof(signal_names) / sizeof(signal_names[0]);

const struct flag_def access_modes[] = {
	{ 0, "F_OK" },
	{ 1, "X_OK" },
	{ 2, "W_OK" },
	{ 4, "R_OK" },
};
const int access_modes_n = sizeof(access_modes) / sizeof(access_modes[0]);

const struct flag_def sock_domains[] = {
	{ 0, "AF_UNSPEC" },  { 1, "AF_UNIX" },    { 2, "AF_INET" },
	{ 3, "AF_AX25" },    { 4, "AF_IPX" },     { 5, "AF_APPLETALK" },
	{ 6, "AF_NETROM" },  { 7, "AF_BRIDGE" },  { 8, "AF_ATMPVC" },
	{ 9, "AF_X25" },     { 10, "AF_INET6" },  { 12, "AF_DECnet" },
	{ 15, "AF_NETBEUI" },{ 16, "AF_SECURITY" },{ 17, "AF_KEY" },
	{ 18, "AF_NETLINK" },{ 22, "AF_PPPOX" },  { 23, "AF_WANPIPE" },
	{ 25, "AF_XDP" },    { 31, "AF_BLUETOOTH" },{ 40, "AF_VSOCK" },
	{ 44, "AF_CAN" },    { 45, "AF_TIPC" },
};
const int sock_domains_n = sizeof(sock_domains) / sizeof(sock_domains[0]);

const struct flag_def sock_types[] = {
	{ 1, "SOCK_STREAM" },    { 2, "SOCK_DGRAM" },
	{ 3, "SOCK_RAW" },       { 4, "SOCK_RDM" },
	{ 5, "SOCK_SEQPACKET" }, { 6, "SOCK_DCCP" },
	{ 10, "SOCK_PACKET" },
	{ 0x80000, "SOCK_CLOEXEC" },
	{ 0x800, "SOCK_NONBLOCK" },
};
const int sock_types_n = sizeof(sock_types) / sizeof(sock_types[0]);

const struct flag_def clone_flags[] = {
	{ 0x00000100, "CLONE_VM" },
	{ 0x00000200, "CLONE_FS" },
	{ 0x00000400, "CLONE_FILES" },
	{ 0x00000800, "CLONE_SIGHAND" },
	{ 0x00002000, "CLONE_PTRACE" },
	{ 0x00004000, "CLONE_VFORK" },
	{ 0x00008000, "CLONE_PARENT" },
	{ 0x00010000, "CLONE_THREAD" },
	{ 0x00020000, "CLONE_NEWNS" },
	{ 0x00040000, "CLONE_SYSVSEM" },
	{ 0x00080000, "CLONE_SETTLS" },
	{ 0x00100000, "CLONE_PARENT_SETTID" },
	{ 0x00200000, "CLONE_CHILD_CLEARTID" },
	{ 0x00400000, "CLONE_DETACHED" },
	{ 0x00800000, "CLONE_UNTRACED" },
	{ 0x01000000, "CLONE_CHILD_SETTID" },
	{ 0x02000000, "CLONE_NEWCGROUP" },
	{ 0x04000000, "CLONE_NEWUTS" },
	{ 0x08000000, "CLONE_NEWIPC" },
	{ 0x10000000, "CLONE_NEWUSER" },
	{ 0x20000000, "CLONE_NEWPID" },
	{ 0x40000000, "CLONE_NEWNET" },
	{ 0x80000000, "CLONE_IO" },
};
const int clone_flags_n = sizeof(clone_flags) / sizeof(clone_flags[0]);

void
format_flags(FILE *outf, const struct flag_def *table, int n,
             unsigned long val, const char *zero_name)
{
	int first = 1;
	unsigned long seen = 0;

	if (val == 0 && zero_name) {
		fprintf(outf, "%s", zero_name);
		return;
	}

	for (int i = 0; i < n; i++) {
		if (table[i].value && (val & table[i].value) == table[i].value) {
			fprintf(outf, "%s%s", first ? "" : "|", table[i].name);
			seen |= table[i].value;
			first = 0;
		}
	}

	if (val & ~seen)
		fprintf(outf, "%s0x%lx", first ? "" : "|", val & ~seen);

	if (first)
		fprintf(outf, "0");
}
