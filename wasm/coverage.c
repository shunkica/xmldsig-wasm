/*
 * Only in the build for wasm/coverage.sh: gives test/support/wasm-coverage.ts the counters of LLVM, which the memory of the module holds.
 */
#include <stdint.h>

/* Defining it leaves out the part of the runtime that writes a file when the program ends. */
int __llvm_profile_runtime;

uint64_t *__llvm_profile_begin_counters(void);
uint64_t *__llvm_profile_end_counters(void);
uint64_t __llvm_profile_get_size_for_buffer(void);
int __llvm_profile_write_buffer(char *buffer);

#define EXPORT(name) __attribute__((export_name(#name)))

EXPORT(getCounters) uint64_t *get_counters(void) { return __llvm_profile_begin_counters(); }

EXPORT(getCountersEnd) uint64_t *get_counters_end(void) { return __llvm_profile_end_counters(); }

EXPORT(getProfileSize) int get_profile_size(void) { return __llvm_profile_get_size_for_buffer(); }

/** Write what llvm-profdata reads. @returns 0 if that worked */
EXPORT(writeProfile) int write_profile(char *buffer) { return __llvm_profile_write_buffer(buffer); }
