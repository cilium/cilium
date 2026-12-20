#!/usr/bin/env bash
# Copyright Authors of Cilium
# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cp -R "$root/bpf" "$tmp/bpf"
cp "$root/Makefile.defs" "$root/Makefile.quiet" "$tmp/"
mkdir -p "$tmp/pkg/alignchecker"
rm -f "$tmp/bpf/"*.o "$tmp/bpf/.rebuild_all" "$tmp/bpf/Makefile.override"
cat > "$tmp/clang" <<'CLANG'
#!/bin/sh
while [ "$#" -gt 0 ] && [ "$1" != -o ]; do shift; done
[ "$#" -gt 1 ] || exit 2
shift
printf '%s\n' "$1" >> "$LOG"
printf 'object\n' > "$1"
[ "${FAKE_FAIL:-0}" = 0 ]
CLANG
chmod +x "$tmp/clang"
export LOG="$tmp/log" GOTOOLCHAIN=local NATIVE_ARCH=amd64
run() {
  local expected=$1 flags=$2 count
  : > "$LOG"
  make -s -C "$tmp/bpf" -j4 CLANG="$tmp/clang" BPF_COMMON_OPTIONS="$flags" all
  count=$(wc -l < "$LOG")
  [ "$count" -eq "$expected" ] || { echo "expected $expected compiles, got $count" >&2; exit 1; }
}
run 7 ''
run 0 ''
run 7 '-DTEST="a b"'
run 7 ''
run_config() {
    local expected=$1 compiler=$2 flags=$3 count
    : > "$LOG"
    make -s -C "$tmp/bpf" -j4 CLANG="$compiler" BPF_COMMON_OPTIONS="" CLANG_FLAGS="$flags" all
    count=$(wc -l < "$LOG")
    [ "$count" -eq "$expected" ] || { echo "expected $expected compiles, got $count" >&2; exit 1; }
}
cp "$tmp/clang" "$tmp/clang2"
run_config 7 "$tmp/clang" -g1
run_config 0 "$tmp/clang" -g1
run_config 7 "$tmp/clang2" -g1
if FAKE_FAIL=1 make -s -C "$tmp/bpf" CLANG="$tmp/clang" BPF_COMMON_OPTIONS=-DFAIL bpf_lxc.o; then
  echo "expected compilation failure" >&2; exit 1
fi
[ ! -e "$tmp/bpf/bpf_lxc.o" ] || { echo "failed output retained" >&2; exit 1; }
: > "$LOG"
make -s -C "$tmp/bpf" CLANG="$tmp/clang" BPF_COMMON_OPTIONS=-DFAIL bpf_lxc.o
[ "$(wc -l < "$LOG")" -eq 1 ] || { echo "retry did not compile" >&2; exit 1; }
# Target-specific overrides must invalidate only the affected object.
printf '%s\n' 'bpf_lxc.o: BPF_COMMON_OPTIONS += -DEXTRA=1' > "$tmp/bpf/Makefile.override"
: > "$LOG"
make -s -C "$tmp/bpf" CLANG="$tmp/clang" bpf_lxc.o
make -s -C "$tmp/bpf" CLANG="$tmp/clang" bpf_lxc.o
[ "$(wc -l < "$LOG")" -eq 1 ] || { echo "unchanged target override rebuilt" >&2; exit 1; }
make -n -C "$tmp/bpf" CLANG="$tmp/clang" bpf_lxc.o > "$tmp/dry"
if grep -Fq "$tmp/clang " "$tmp/dry"; then echo "dry run falsely rebuilds" >&2; exit 1; fi
printf '%s\n' 'bpf_lxc.o: BPF_COMMON_OPTIONS += -DEXTRA=2' > "$tmp/bpf/Makefile.override"
make -n -C "$tmp/bpf" CLANG="$tmp/clang" bpf_lxc.o > "$tmp/dry"
grep -Fq "$tmp/clang " "$tmp/dry" || { echo "dry run missed change" >&2; exit 1; }
make -s -C "$tmp/bpf" CLANG="$tmp/clang" bpf_lxc.o
[ "$(wc -l < "$LOG")" -eq 2 ] || { echo "changed target override missed" >&2; exit 1; }
echo "BPF rebuild scheduling OK"
