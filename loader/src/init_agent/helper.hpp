#pragma once

#include <sys/types.h>

// Internal entry points linked into the resident agent. These are not a DSO ABI.
extern "C" int neo_init_helper_configure(const char *workdir);
extern "C" void neo_init_helper_before_exec(const char *file);
extern "C" void neo_init_helper_child_reaped(pid_t child, int status);
