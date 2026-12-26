#!/usr/bin/env bash
# Fail if there is a line or branch of parser.c or c14n.c that the tests never run. What can't reasonably be tested is in a line with
# LCOV_EXCL_LINE, or between LCOV_EXCL_START and LCOV_EXCL_STOP, which llvm-cov leaves out.
#
# Usage: source emsdk_env.sh of the Emscripten SDK, then npm run coverage:wasm
# Needs what build.sh needs. Writes coverage/wasm/index.html, which shows the code with its counts.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."
output=$PWD/coverage/wasm
module=$output/libxml2.wasm
work=$(mktemp -d)
mkdir -p "$output" "$work/profiles"

wasm/build.sh --coverage "$module"

WASM_COVERAGE_MODULE=$module WASM_COVERAGE_PROFILES=$work/profiles \
    node --import ./test/support/wasm-coverage.ts --test --test-reporter=dot "test/**/*.test.ts"

llvm=$(em-config LLVM_ROOT)
"$llvm/llvm-profdata" merge --sparse "$work"/profiles/*.profraw --output "$work/coverage.profdata"
llvm_cov() {
    "$llvm/llvm-cov" "$1" "$module" --instr-profile "$work/coverage.profdata" --respect-coverage-exclusion-markers "${@:2}" \
        --sources wasm/parser.c wasm/c14n.c
}
llvm_cov show --format html --show-branches count --output-dir "$output"
# names the places, except for branches in macros, which only the page shows. "-" is for a branch whose condition never runs.
llvm_cov export --format lcov | awk -F '[:,]' '
    /^SF:/ { file = $2 }
    /^(DA|BRDA):.*,(0|-)$/ { print file ":" $2 ": the tests never run this " ($1 == "DA" ? "line" : "branch") }
'
llvm_cov report
llvm_cov export --summary-only | node -e '
    const { totals } = JSON.parse(fs.readFileSync(0, "utf8")).data[0];
    const isComplete = kind => totals[kind].count > 0 && totals[kind].covered === totals[kind].count;
    process.exitCode = ["regions", "functions", "lines", "branches"].every(isComplete) ? 0 : 1;
' || {
    echo "The tests don't run all of parser.c and c14n.c: see $output/index.html" >&2
    exit 1
}
