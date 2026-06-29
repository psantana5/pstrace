#ifndef FLAGS_H
#define FLAGS_H

#include <stdio.h>

struct flag_def {
	unsigned long   value;
	const char     *name;
};

void format_flags(FILE *outf, const struct flag_def *table, int n,
                  unsigned long val, const char *zero_name);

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
