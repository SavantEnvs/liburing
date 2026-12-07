#!/usr/bin/env bash
#
# mayhem/build.sh — build liburing's fuzz harnesses and the known-answer test.
#
# Runs inside the commit image as `mayhem` in /mayhem; CC/CXX/SANITIZER_FLAGS/LIB_FUZZING_ENGINE/
# STANDALONE_FUZZ_MAIN come from the base image. liburing has no dependencies.
#   1. configure with --use-libc (the default x86-64 build is -nostdlib/-ffreestanding with its own
#      malloc/memset, which cannot link the sanitizer and fuzzer runtimes).
#   2. src/liburing.a with the project's normal flags -> mayhem/out/selftest (run by test.sh).
#   3. src/liburing.a again with $SANITIZER_FLAGS $DEBUG_FLAGS -> the fuzz + -standalone binaries.
# Re-runnable: each library build starts from `make -C src clean`. Nothing is fetched.
set -euo pipefail

[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"
OUT="$SRC/mayhem/out"
mkdir -p "$OUT"

# 1) configure (writes config-host.{h,mak} and src/include/liburing/{compat,io_uring_version}.h,
#    all gitignored, so a git-clean'ed tree regenerates them here)
#    `make -C src clean` deletes the generated headers, so configure runs again after each clean.
configure() { ./configure --use-libc --cc="$CC" --cxx="$CXX" >/dev/null; }

# 2) normal-flag library + known-answer test (the test.sh oracle)
make -C src clean >/dev/null
configure
make -C src -j"$MAYHEM_JOBS" ENABLE_SHARED=0 \
	CFLAGS="-O2 -Wall -Wextra $COVERAGE_FLAGS" liburing.a
"$CC" -O2 -Wall $COVERAGE_FLAGS -D_GNU_SOURCE -Isrc/include \
	mayhem/selftest.c src/liburing.a -o "$OUT/selftest"

# 3) sanitized, coverage-instrumented (fuzzer-no-link) library + harnesses. The harness TUs are where the recvmsg helpers (inline in
#    liburing.h) are compiled, so they get the sanitizers too. -fno-sanitize=alignment on the
#    harness compile only: a msg_namelen that is not a multiple of 8 places the cmsghdr the
#    helpers read misaligned (e.g. a 28-byte sockaddr_in6), which UBSan would report on nearly
#    every input; ASan and the rest of UBSan stay on and halting.
make -C src clean >/dev/null
configure
make -C src -j"$MAYHEM_JOBS" ENABLE_SHARED=0 \
	CFLAGS="-O1 $SANITIZER_FLAGS $DEBUG_FLAGS -fsanitize=fuzzer-no-link" liburing.a

HFLAGS="-O1 $SANITIZER_FLAGS $DEBUG_FLAGS -fsanitize=fuzzer-no-link -fno-sanitize=alignment -D_GNU_SOURCE -Isrc/include"
"$CXX" $SANITIZER_FLAGS $DEBUG_FLAGS -c mayhem/lsan_off.cc -o "$OUT/lsan_off.o"
"$CC" $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$OUT/standalone_main.o"

for h in fuzz_recvmsg fuzz_memory_size; do
	"$CC" $HFLAGS -c "mayhem/harnesses/$h.c" -o "$OUT/$h.o"
	"$CXX" $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE \
		"$OUT/$h.o" "$OUT/lsan_off.o" src/liburing.a -o "/mayhem/$h"
	"$CXX" $SANITIZER_FLAGS $DEBUG_FLAGS \
		"$OUT/standalone_main.o" "$OUT/$h.o" "$OUT/lsan_off.o" src/liburing.a \
		-o "/mayhem/$h-standalone"
done
