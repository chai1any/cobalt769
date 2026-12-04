#!/bin/sh
# Fails if the compiled library contains a hardware division instruction.
#
# The crate is built at each optimisation level given (default: z, s, 2 and 3) with
# all features, and its object code and binaries are disassembled. No `div` or
# `idiv` may appear in any function of the library archive, or in any
# `cobalt769::` function linked into a binary. The measurement harnesses
# (`bench::`, `dudect::`) and the standard library's formatting and backtrace
# code are outside the check.
#
# Usage: tools/check_no_div.sh [opt-level ...]     (x86-64, needs objdump)
set -eu
asm=$(mktemp)
trap 'rm -f "$asm"' EXIT
cd "$(dirname "$0")/.."
status=0
[ $# -gt 0 ] || set -- z s 2 3
for level in "$@"; do
    dir="target/divcheck-$level"
    CARGO_PROFILE_RELEASE_OPT_LEVEL="$level" \
        cargo build --quiet --release --locked --offline --all-features --lib --bins --target-dir "$dir"
    for file in libcobalt769.rlib cobalt769 bench dudect; do
        case "$file" in *.rlib) scope='.' ;; *) scope='<cobalt769::|<<cobalt769::' ;; esac
        objdump -d -C --no-show-raw-insn "$dir/release/$file" > "$asm"
        found=$(awk -v scope="$scope" '
            /^[0-9a-f]+ <.*>:$/ { symbol = $0 }
            /\t(div|idiv)[bwlq]?[ \t]/ && symbol ~ scope { print "    " symbol; print "    " $0 }' "$asm")
        if [ -n "$found" ]; then
            echo "opt-level=$level $file: division instructions found"
            echo "$found"
            status=1
        else
            echo "opt-level=$level $file: no div/idiv"
        fi
    done
done
exit $status
