#!/usr/bin/env bash
# Build and run the same bundled interpreter with address and UB checks.
set -euo pipefail
cd "$(dirname "$0")/.."
cauce_root=$(pwd -P)
[[ "$cauce_root" == "$(git rev-parse --show-toplevel)" ]]
mkdir -p "$cauce_root/work/pcre-sanitizers"
cauce_sanitizer_work=$(mktemp -d "$cauce_root/work/pcre-sanitizers/run.XXXXXXXX")
mkdir "$cauce_sanitizer_work/tmp"
export TMPDIR="$cauce_sanitizer_work/tmp"
cp native/pcre2/pcre2.h.generic "$cauce_sanitizer_work/pcre2.h"
cp native/pcre2/config.h.generic "$cauce_sanitizer_work/config.h"
cp native/pcre2/pcre2_chartables.c.dist "$cauce_sanitizer_work/pcre2_chartables.c"
clang --version
clang -std=c99 -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all \
  -DHAVE_CONFIG_H -DPCRE2_STATIC -DPCRE2_CODE_UNIT_WIDTH=8 -DSUPPORT_PCRE2_8 -DSUPPORT_UNICODE \
  -I native/pcre2 -I "$cauce_sanitizer_work" native/pcre2/*.c "$cauce_sanitizer_work/pcre2_chartables.c" \
  native/pcre2_bridge.c fuzz/pcre_interpreter.c -o "$cauce_sanitizer_work/pcre-interpreter"
"$cauce_sanitizer_work/pcre-interpreter"
