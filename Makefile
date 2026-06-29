.PHONY: all clean

CC       = cc
CFLAGS   = -std=c11 -Wall -Wextra -Wpedantic -O2 -g -Isrc
LDFLAGS  =

SRCDIR   = src
OBJDIR   = obj
SRCS     = $(SRCDIR)/pstrace.c $(SRCDIR)/syscalls.c $(SRCDIR)/flags.c
OBJS     = $(OBJDIR)/pstrace.o $(OBJDIR)/syscalls.o $(OBJDIR)/flags.o

all: pstrace

pstrace: $(OBJS)
	$(CC) $(CFLAGS) -o $@ $(OBJS) $(LDFLAGS)

$(OBJDIR):
	mkdir -p $(OBJDIR)

$(OBJDIR)/pstrace.o:  $(SRCDIR)/pstrace.c  $(SRCDIR)/syscalls.h $(SRCDIR)/flags.h | $(OBJDIR)
	$(CC) $(CFLAGS) -c -o $@ $<

$(OBJDIR)/syscalls.o: $(SRCDIR)/syscalls.c $(SRCDIR)/syscalls.h | $(OBJDIR)
	$(CC) $(CFLAGS) -c -o $@ $<

$(OBJDIR)/flags.o:    $(SRCDIR)/flags.c    $(SRCDIR)/flags.h    | $(OBJDIR)
	$(CC) $(CFLAGS) -c -o $@ $<

clean:
	rm -f pstrace
	rm -rf $(OBJDIR)
