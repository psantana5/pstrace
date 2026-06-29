#define _GNU_SOURCE
#include <sys/ptrace.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <sys/types.h>
#include <signal.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <stdarg.h>

#include "syscalls.h"
#include "flags.h"

#define MAX_TRACEES 256
#define STRBUF_SIZE 1024
#define STRMAX      32

enum {
	STATE_IDLE,
	STATE_ENTER,
	STATE_INTERRUPTED,
};

struct tracee {
	pid_t           pid;
	int             state;
	int             opts_set;
	int             skip_syscall;
	unsigned long   args[MAX_ARGS];
	enum arg_type   arg_types[MAX_ARGS];
	int             nargs;
	const char     *syscall_name;
};

static struct tracee    tracees[MAX_TRACEES];
static int              n_tracees;
static int              follow_forks;
static FILE            *outf;
static unsigned long    ptrace_opts;

static void __attribute__((noreturn))
die(const char *fmt, ...)
{
	va_list ap;
	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
	fprintf(stderr, "\n");
	exit(1);
}

static void
usage(void)
{
	fprintf(stderr,
	    "Usage: pstrace [OPTION]... [COMMAND [ARG]...]\n"
	    "       pstrace [OPTION]... -p PID\n"
	    "\n"
	    "Trace system calls and signals of a process.\n"
	    "\n"
	    "  -f          follow forks (trace child processes)\n"
	    "  -p PID      attach to an existing process\n"
	    "  -o FILE     write trace output to FILE instead of stderr\n"
	    "  -h          show this help and exit\n"
	    "\n"
	    "Examples:\n"
	    "  pstrace /bin/ls -l          trace a single command\n"
	    "  pstrace -f make             trace all child processes\n"
	    "  pstrace -p 1234             attach to running PID\n"
	    "  pstrace -o trace.out cat f  write trace to file\n");
	exit(2);
}

static struct tracee *
find_tracee(pid_t pid)
{
	for (int i = 0; i < n_tracees; i++)
		if (tracees[i].pid == pid)
			return &tracees[i];
	return NULL;
}

static struct tracee *
add_tracee(pid_t pid)
{
	struct tracee *t;

	if (n_tracees >= MAX_TRACEES)
		die("pstrace: too many tracees (max %d)", MAX_TRACEES);

	t = &tracees[n_tracees++];
	memset(t, 0, sizeof(*t));
	t->pid = pid;
	return t;
}

static void
remove_tracee(pid_t pid)
{
	for (int i = 0; i < n_tracees; i++) {
		if (tracees[i].pid == pid) {
			tracees[i] = tracees[--n_tracees];
			return;
		}
	}
}

static int
peek_word(pid_t pid, unsigned long addr, long *out)
{
	errno = 0;
	*out = ptrace(PTRACE_PEEKDATA, pid, (void *)addr, NULL);
	return errno ? -1 : 0;
}

static char *
read_string(pid_t pid, unsigned long addr, int *truncated)
{
	static char buf[STRBUF_SIZE];
	char *p = buf;
	unsigned long off = 0;
	size_t remain = STRMAX;
	int done = 0;

	*truncated = 0;

	while (remain > 0 && !done) {
		long word;
		if (peek_word(pid, addr + off, &word) < 0)
			break;

		for (int i = 0; i < (int)sizeof(long) && remain > 0; i++) {
			unsigned char c = ((unsigned char *)&word)[i];
			if (c == '\0') { done = 1; break; }
			if (c == '\n')      { if (remain < 2) break; *p++ = '\\'; *p++ = 'n'; remain -= 2; }
			else if (c == '\t')  { if (remain < 2) break; *p++ = '\\'; *p++ = 't'; remain -= 2; }
			else if (c == '\r')  { if (remain < 2) break; *p++ = '\\'; *p++ = 'r'; remain -= 2; }
			else if (c == '\\')  { if (remain < 2) break; *p++ = '\\'; *p++ = '\\'; remain -= 2; }
			else if (c == '"')   { if (remain < 2) break; *p++ = '\\'; *p++ = '"'; remain -= 2; }
			else if (c >= 32 && c < 127) { *p++ = (char)c; remain--; }
			else {
				if (remain < 5) break;
				int n = snprintf(p, 5, "\\x%02x", c);
				p += n; remain -= (size_t)n;
			}
		}
		off += sizeof(long);
	}

	if (!done)
		*truncated = 1;

	*p = '\0';
	return buf;
}

static void
format_arg(pid_t pid, unsigned long val, enum arg_type type)
{
	switch (type) {
	case ARG_INT:
		fprintf(outf, "%d", (int)val);
		break;
	case ARG_OCT:
		fprintf(outf, "0%lo", val);
		break;
	case ARG_STR:
		if (val == 0) {
			fprintf(outf, "NULL");
		} else {
			int trunc;
			char *s = read_string(pid, val, &trunc);
			fprintf(outf, "\"%s\"%s", s, trunc ? "..." : "");
		}
		break;
	case ARG_FD:
		if ((int)val == -100)
			fprintf(outf, "AT_FDCWD");
		else
			fprintf(outf, "%d", (int)val);
		break;
	case ARG_OFLAG:
		format_flags(outf, open_flags, open_flags_n, val, "O_RDONLY");
		break;
	case ARG_MMAP_PROT:
		format_flags(outf, mmap_prot, mmap_prot_n, val, "PROT_NONE");
		break;
	case ARG_MMAP_FLAGS:
		format_flags(outf, mmap_flags, mmap_flags_n, val, NULL);
		break;
	case ARG_CLONE_FLAGS:
		format_flags(outf, clone_flags, clone_flags_n, val, NULL);
		break;
	case ARG_SOCK_DOMAIN:
		format_flags(outf, sock_domains, sock_domains_n, val, NULL);
		break;
	case ARG_SOCK_TYPE:
		format_flags(outf, sock_types, sock_types_n, val, NULL);
		break;
	case ARG_SIGNAL:
		format_flags(outf, signal_names, signal_names_n, val, NULL);
		break;
	case ARG_ACCESS:
		format_flags(outf, access_modes, access_modes_n, val, "F_OK");
		break;
	case ARG_HEX:
	case ARG_NONE:
	default:
		fprintf(outf, "0x%lx", val);
		break;
	}
}

static void
format_retval(long val)
{
	if (val >= 0) {
		if ((unsigned long)val < 0x100000000UL)
			fprintf(outf, "%ld", val);
		else
			fprintf(outf, "0x%lx", (unsigned long)val);
	} else if (val > -4096) {
		int e = (int)(-val);
		const char *name = errno_name(e);
		if (name)
			fprintf(outf, "-1 %s (%s)", name, strerror(e));
		else
			fprintf(outf, "-1 errno=%d (%s)", e, strerror(e));
	} else {
		fprintf(outf, "0x%lx", val);
	}
}

static pid_t output_pid;

static void
print_entry(struct tracee *t, pid_t pid)
{
	if (follow_forks && output_pid && output_pid != pid) {
		struct tracee *ot = find_tracee(output_pid);
		if (ot && ot->state == STATE_ENTER) {
			fprintf(outf, " <unfinished ...>\n");
			ot->state = STATE_INTERRUPTED;
		}
	}
	output_pid = pid;

	if (follow_forks)
		fprintf(outf, "[pid %d] ", pid);

	fprintf(outf, "%s(", t->syscall_name);
	for (int i = 0; i < t->nargs; i++) {
		if (i > 0)
			fprintf(outf, ", ");
		format_arg(pid, t->args[i], t->arg_types[i]);
	}
}

static void
print_exit(struct tracee *t, pid_t pid, long retval)
{
	if (t->state == STATE_ENTER) {
		fprintf(outf, ") = ");
		format_retval(retval);
		fprintf(outf, "\n");
		output_pid = 0;
	} else if (t->state == STATE_INTERRUPTED) {
		output_pid = pid;
		if (follow_forks)
			fprintf(outf, "[pid %d] ", pid);
		fprintf(outf, "%s(", t->syscall_name);
		for (int i = 0; i < t->nargs; i++) {
			if (i > 0)
				fprintf(outf, ", ");
			format_arg(pid, t->args[i], t->arg_types[i]);
		}
		fprintf(outf, ") = ");
		format_retval(retval);
		fprintf(outf, "\n");
		output_pid = 0;
	}
	t->state = STATE_IDLE;
}

static const char *
sicode_name(int sig, int code)
{
	if (sig == SIGCHLD) {
		switch (code) {
		case 1:  return "CLD_EXITED";
		case 2:  return "CLD_KILLED";
		case 3:  return "CLD_DUMPED";
		case 4:  return "CLD_TRAPPED";
		case 5:  return "CLD_STOPPED";
		case 6:  return "CLD_CONTINUED";
		}
	}
	switch (code) {
	case 0:   return "SI_USER";
	case -1:  return "SI_QUEUE";
	case -2:  return "SI_TIMER";
	case -3:  return "SI_MESGQ";
	case -4:  return "SI_ASYNCIO";
	case -5:  return "SI_SIGIO";
	case -6:  return "SI_TKILL";
	}
	if (code > 0 && code < 0x80) return "SI_KERNEL";
	return NULL;
}

static void
handle_signal(struct tracee *t, pid_t pid, int sig)
{
	siginfo_t si;

	if (t->state == STATE_ENTER) {
		fprintf(outf, " <unfinished ...>\n");
		t->state = STATE_INTERRUPTED;
	}

	fprintf(outf, "--- %s {si_signo=%s", strsignal(sig), strsignal(sig));

	if (ptrace(PTRACE_GETSIGINFO, pid, NULL, &si) == 0) {
		const char *cn = sicode_name(sig, si.si_code);
		fprintf(outf, ", si_code=%s", cn ? cn : "?");

		if (si.si_code <= 0) {
			fprintf(outf, ", si_pid=%d, si_uid=%d",
			    si.si_pid, si.si_uid);
		}

		if (sig == SIGCHLD && (unsigned)si.si_code <= 6) {
			fprintf(outf, ", si_status=%d", si.si_status);
		}

		if (sig == SIGILL || sig == SIGFPE ||
		    sig == SIGSEGV || sig == SIGBUS)
			fprintf(outf, ", si_addr=%p", si.si_addr);
	} else {
		fprintf(outf, ", si_code=?");
	}

	fprintf(outf, "} ---\n");
}

static void
finish_entry(struct tracee *t, pid_t pid)
{
	if (t->state == STATE_ENTER) {
		fprintf(outf, ") = ?\n");
		output_pid = 0;
	} else if (t->state == STATE_INTERRUPTED) {
		output_pid = pid;
		if (follow_forks)
			fprintf(outf, "[pid %d] ", pid);
		fprintf(outf, "%s(", t->syscall_name);
		for (int i = 0; i < t->nargs; i++) {
			if (i > 0)
				fprintf(outf, ", ");
			format_arg(pid, t->args[i], t->arg_types[i]);
		}
		fprintf(outf, ") = ?\n");
		output_pid = 0;
	}
	t->state = STATE_IDLE;
}

static void
handle_sysexit(struct tracee *t, pid_t pid, struct user_regs_struct *regs)
{
	print_exit(t, pid, (long)regs->rax);
}

static void
handle_sysenter(struct tracee *t, pid_t pid, struct user_regs_struct *regs)
{
	long nr = (long)regs->orig_rax;
	const struct syscall_info *inf = syscall_lookup(nr);

	t->state = STATE_ENTER;
	t->args[0] = regs->rdi;
	t->args[1] = regs->rsi;
	t->args[2] = regs->rdx;
	t->args[3] = regs->r10;
	t->args[4] = regs->r8;
	t->args[5] = regs->r9;

	if (inf) {
		t->syscall_name = inf->name;
		t->nargs = inf->nargs;
		memcpy(t->arg_types, inf->args, sizeof(inf->args));
	} else {
		t->syscall_name = "unknown";
		t->nargs = 6;
		for (int i = 0; i < 6; i++)
			t->arg_types[i] = ARG_HEX;
	}

	print_entry(t, pid);
	fflush(outf);
}

static void
handle_event(struct tracee *t, pid_t pid, int event)
{
	switch (event) {
	case PTRACE_EVENT_FORK:
	case PTRACE_EVENT_VFORK:
	case PTRACE_EVENT_CLONE: {
		unsigned long child_pid;
		ptrace(PTRACE_GETEVENTMSG, pid, NULL, &child_pid);

		if (t->state == STATE_ENTER) {
			fprintf(outf, " <unfinished ...>\n");
			t->state = STATE_INTERRUPTED;
		}

		fprintf(outf, "+++ %s -> %lu +++\n",
		    event == PTRACE_EVENT_FORK  ? "fork"  :
		    event == PTRACE_EVENT_VFORK ? "vfork" :
		    event == PTRACE_EVENT_CLONE ? "clone" : "???",
		    child_pid);

		if (follow_forks)
			add_tracee((pid_t)child_pid);
		else
			ptrace(PTRACE_DETACH, (pid_t)child_pid, NULL, NULL);
		break;
	}
	case PTRACE_EVENT_EXEC:
		if (t->state == STATE_ENTER) {
			fprintf(outf, " <unfinished ...>\n");
			t->state = STATE_INTERRUPTED;
		}
		fprintf(outf, "+++ execve +++\n");
		break;
	default:
		break;
	}
}

static int
do_trace(pid_t pid)
{
	struct tracee *t;
	int status;

	t = find_tracee(pid);
	if (!t)
		t = add_tracee(pid);

	while (1) {
		pid_t w;

		if (follow_forks)
			w = waitpid(-1, &status, __WALL);
		else
			w = waitpid(pid, &status, 0);

		if (w < 0) {
			if (errno == ECHILD)
				break;
			if (errno == EINTR)
				continue;
			perror("pstrace: waitpid");
			break;
		}

		t = find_tracee(w);
		if (!t)
			t = add_tracee(w);

		if (!t->opts_set) {
			ptrace(PTRACE_SETOPTIONS, w, NULL, ptrace_opts);
			t->opts_set = 1;
		}

		if (WIFEXITED(status)) {
			if (t->state >= STATE_ENTER)
				finish_entry(t, w);
			fprintf(outf, "+++ exited with %d +++\n",
			    WEXITSTATUS(status));
			remove_tracee(w);
			if (w == pid && !follow_forks)
				break;
			continue;
		}

		if (WIFSIGNALED(status)) {
			if (t->state >= STATE_ENTER)
				finish_entry(t, w);
			fprintf(outf, "+++ killed by %s +++\n",
			    strsignal(WTERMSIG(status)));
			remove_tracee(w);
			if (w == pid && !follow_forks)
				break;
			continue;
		}

		if (!WIFSTOPPED(status))
			continue;

		int sig = WSTOPSIG(status);

		if (sig == (SIGTRAP | 0x80)) {
			struct user_regs_struct regs;

			if (ptrace(PTRACE_GETREGS, w, NULL, &regs) < 0) {
				perror("pstrace: PTRACE_GETREGS");
				goto next;
			}

			if (t->skip_syscall) {
				t->skip_syscall = 0;
				t->state = STATE_IDLE;
				sig = 0;
				goto next;
			}

			if (t->state == STATE_IDLE)
				handle_sysenter(t, w, &regs);
			else
				handle_sysexit(t, w, &regs);

			sig = 0;
		} else if (sig == SIGTRAP) {
			int ev = ((unsigned int)status >> 16) & 0xff;

			switch (ev) {
			case PTRACE_EVENT_FORK:
			case PTRACE_EVENT_VFORK:
			case PTRACE_EVENT_CLONE:
			case PTRACE_EVENT_EXEC:
			case PTRACE_EVENT_VFORK_DONE:
			case PTRACE_EVENT_EXIT:
			case PTRACE_EVENT_SECCOMP:
			case PTRACE_EVENT_STOP:
				handle_event(t, w, ev);
				break;
			}
			sig = 0;
		} else if (sig == SIGSTOP) {
			sig = SIGCONT;
		} else {
			handle_signal(t, w, sig);
		}

next:
		if (ptrace(PTRACE_SYSCALL, w, NULL, (long)sig) < 0) {
			if (errno == ESRCH) {
				remove_tracee(w);
				if (w == pid && !follow_forks)
					break;
				continue;
			}
			perror("pstrace: PTRACE_SYSCALL");
			break;
		}
	}

	while (n_tracees > 0)
		remove_tracee(tracees[0].pid);

	return 0;
}

static pid_t
do_child(char *argv[])
{
	pid_t pid = fork();

	if (pid < 0) {
		perror("pstrace: fork");
		exit(1);
	}

	if (pid == 0) {
		ptrace(PTRACE_TRACEME, 0, NULL, NULL);
		execvp(argv[0], argv);
		perror("pstrace: execvp");
		_exit(127);
	}

	return pid;
}

static void
attach_proc(pid_t pid)
{
	if (ptrace(PTRACE_ATTACH, pid, NULL, NULL) < 0)
		die("pstrace: cannot attach to %d: %s", pid, strerror(errno));

	struct tracee *t = add_tracee(pid);
	t->skip_syscall = 1;
}

int
main(int argc, char *argv[])
{
	pid_t pid = 0;
	int opt;
	int attach = 0;
	const char *outfile = NULL;

	outf = stderr;
	opterr = 0;

	while ((opt = getopt(argc, argv, "+:fhp:o:")) != -1) {
		switch (opt) {
		case 'f':
			follow_forks = 1;
			break;
		case 'p':
			pid = (pid_t)atoi(optarg);
			attach = 1;
			break;
		case 'o':
			outfile = optarg;
			break;
		case 'h':
			usage();
			break;
		case ':':
			if (optopt == 'p')
				die("pstrace: -p requires a PID argument");
			if (optopt == 'o')
				die("pstrace: -o requires a filename argument");
			die("pstrace: -%c requires an argument", optopt);
			break;
		case '?':
		default:
			die("pstrace: unknown option '-%c'", optopt);
			break;
		}
	}

	if (attach && optind != argc)
		die("pstrace: cannot specify both -p and a command");

	if (!attach && optind >= argc)
		usage();

	if (outfile) {
		FILE *f = fopen(outfile, "w");
		if (!f)
			die("pstrace: cannot open %s: %s", outfile,
			    strerror(errno));
		outf = f;
	}

	ptrace_opts = PTRACE_O_TRACESYSGOOD
	            | PTRACE_O_TRACEFORK
	            | PTRACE_O_TRACEVFORK
	            | PTRACE_O_TRACECLONE
	            | PTRACE_O_TRACEEXEC;

	if (attach) {
		attach_proc(pid);
	} else {
		pid = do_child(argv + optind);
	}

	do_trace(pid);

	if (outfile)
		fclose(outf);

	return 0;
}
