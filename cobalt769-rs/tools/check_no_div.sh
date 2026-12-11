#!/bin/sh
# Fails if the compiled library contains a hardware division instruction.
#
# The crate is built at each optimisation level given (default: z, s, 2 and 3) with
# all features, and its object code and binaries are disassembled. No `div` or
# `idiv` may appear in any function of the library archive, or in any
# `cobalt769::` function linked into a binary. The C interface in
# ../cobalt769-ffi is built at the same level, and its shared library may not
# contain a division in any `cobalt769::` or `cobalt769_ffi::` function or in
# an exported `cobalt769_*`, `cobalt769d_*` or `cobalt1033_*` symbol. The
# measurement harnesses (`bench::`, `dudect::`) and the standard library's
# formatting, panic and backtrace code are outside the check.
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
    CARGO_PROFILE_RELEASE_OPT_LEVEL="$level" \
        cargo build --quiet --release --locked --offline \
        --manifest-path ../cobalt769-ffi/Cargo.toml --target-dir "$dir-ffi"
    for file in libcobalt769.rlib cobalt769 bench dudect ffi; do
        case "$file" in
            *.rlib) scope='.' path="$dir/release/$file" ;;
            ffi) scope='<<?(cobalt769(_ffi)?::|cobalt769_|cobalt769d_|cobalt1033_)'
                path="$dir-ffi/release/libcobalt769_ffi.so" ;;
            *) scope='<cobalt769::|<<cobalt769::' path="$dir/release/$file" ;;
        esac
        objdump -d -C --no-show-raw-insn "$path" > "$asm"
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
