#!/bin/sh
# Runs the x86-64 probes of `cargo make checkct` again on a processor with AVX2.
#
# cargo-checkct models `cpuid` as a processor without optional features, so its probes never
# enter code that run-time detection selects. This script puts checkct/cpuid-avx2.binsec in
# place of that model, in a copy of each script cargo-checkct wrote, and runs BINSEC with the
# arguments of cargo-checkct. The probes of the four-way field and of the X448 ladder must reach
# `field::avx2::load`, so that a model detection rejects cannot pass them on the fallback path.
#
# Usage: checkct/avx2.sh <timeout in seconds> <checks>, after `cargo make checkct`.
set -eu

timeout=$1
checks=$2
model=checkct/cpuid-avx2.binsec
dir=${CARGO_TARGET_DIR:-checkct/target}/x86_64-unknown-linux-gnu/release
driver=$dir/driver

[ -f "$driver" ] || { echo "no x86-64 driver in $dir: run cargo make checkct first" >&2; exit 1; }

# `load` enables AVX2 and its callers do not, so it is never inlined into them. A call from
# another codegen unit adds the suffix LLVM gives a promoted local symbol.
load=$(nm "$driver" | awk '/5field4avx24load(\.llvm\.[0-9]+)?$/ { print $3 }')
[ "$(printf '%s\n' "$load" | grep -c .)" -eq 1 ] || { echo "field::avx2::load not found once in $driver" >&2; exit 1; }

# The probes the driver defines. A reused target directory also holds scripts of removed probes.
names=$(nm "$driver" | sed -n 's/.*___checkct_entrypoint_descriptor__\(.*\)$/\1/p')

failed=0
probes=0
vector=0
for script in "$dir"/driver.*.binsec; do
    case $script in *.avx2.binsec) continue ;; esac
    name=${script##*/driver.driver__driver__}
    name=${name%.binsec}
    printf '%s\n' "$names" | grep -qx "$name" || continue
    out=${script%.binsec}.avx2.binsec
    log=${script%.binsec}.avx2.log
    reach=
    case $name in
        field_x4_*) reach=$load; vector=$((vector + 1)) ;;
        x448 | x448_base) reach=$load ;;
    esac

    # Replace the model of cargo-checkct, which must occur exactly once.
    awk -v model="$model" -v reach="$reach" '
        { line[NR] = $0 }
        END {
            for (i = 1; i <= NR; i++) {
                if (line[i] == "replace opcode 0f a2 by" && line[i + 1] == "    rax := 0" &&
                    line[i + 2] == "    rbx := 0" && line[i + 3] == "    rcx := 0" &&
                    line[i + 4] == "    rdx := 0" && line[i + 5] == "end") {
                    while ((getline m < model) > 0) print m
                    found++
                    i += 5
                } else if (line[i] == "explore all" && reach != "") {
                    print "reach <" reach ">"
                    print line[i]
                } else {
                    print line[i]
                }
            }
            if (found != 1) exit 1
        }' "$script" > "$out" || { echo "$name: the cpuid model of cargo-checkct is not in $script" >&2; exit 1; }

    probes=$((probes + 1))
    if binsec -sse -checkct -sse-depth 1000000000 -sse-jump-enum 64 -sse-script "$out" \
        -sse-timeout "$timeout" -checkct-leak-info halt -checkct-features "$checks" \
        "$driver" > "$log" 2>&1; then
        verdict=$(sed -n 's/.*\[checkct:result\] Program status is : \([a-z]*\).*/\1/p' "$log")
    else
        verdict=error
    fi
    if [ -n "$reach" ] && ! grep -q "reached address" "$log"; then
        verdict="$verdict, fallback path"
    fi
    echo "$name: ${verdict:-no verdict}"
    [ "$verdict" = secure ] || { failed=$((failed + 1)); tail -n 20 "$log"; }
done

[ "$vector" -gt 0 ] || { echo "no probe of the four-way field" >&2; exit 1; }
[ "$probes" -eq "$(printf '%s\n' "$names" | grep -c .)" ] || { echo "a probe of the driver has no script in $dir" >&2; exit 1; }
echo "$((probes - failed)) of $probes probes secure with AVX2"
[ "$failed" -eq 0 ]
