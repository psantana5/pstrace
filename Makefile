.PHONY: all clean

CC       = cc
CFLAGS   = -std=c11 -Wall -Wextra -Wpedantic -O2 -g
LDFLAGS  =

OBJS = pstrace.o syscalls.o

all: pstrace

pstrace: $(OBJS)
	$(CC) $(CFLAGS) -o $@ $(OBJS) $(LDFLAGS)

pstrace.o: pstrace.c syscalls.h
syscalls.o: syscalls.c syscalls.h

clean:
	rm -f pstrace *.o
