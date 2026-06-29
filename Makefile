.PHONY: all clean

CC       = cc
CFLAGS   = -std=c11 -Wall -Wextra -Wpedantic -O2 -g
LDFLAGS  =

OBJDIR   = obj
OBJS     = $(OBJDIR)/pstrace.o $(OBJDIR)/syscalls.o $(OBJDIR)/flags.o

all: pstrace

pstrace: $(OBJS)
	$(CC) $(CFLAGS) -o $@ $(OBJS) $(LDFLAGS)

$(OBJDIR):
	mkdir -p $(OBJDIR)

$(OBJDIR)/pstrace.o:  pstrace.c  syscalls.h flags.h | $(OBJDIR)
	$(CC) $(CFLAGS) -c -o $@ $<

$(OBJDIR)/syscalls.o: syscalls.c syscalls.h | $(OBJDIR)
	$(CC) $(CFLAGS) -c -o $@ $<

$(OBJDIR)/flags.o:    flags.c    flags.h    | $(OBJDIR)
	$(CC) $(CFLAGS) -c -o $@ $<

clean:
	rm -f pstrace
	rm -rf $(OBJDIR)
