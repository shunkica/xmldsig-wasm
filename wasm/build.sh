#!/usr/bin/env bash
# Build src/libxml2.wasm from libxml2, parser.c and c14n.c. The build is reproducible.
#
# Usage: source emsdk_env.sh of the Emscripten SDK, then wasm/build.sh
#        wasm/build.sh --coverage <file> builds a module that counts what runs in parser.c and c14n.c, for wasm/coverage.sh
# Needs Emscripten, CMake, Ninja, curl, patch and xz.
# When updating Emscripten or libxml2, check THIRD-PARTY-LICENSES, and whether the patches and the limit in platform.h are still needed: each
# says how to tell.
# If the module changes for any reason, raise MODULE_VERSION in parser.c and src/xml-parser.ts, and build again.
set -euo pipefail

emscripten=7.0.5
libxml2=2.15.4
sha256=98087fd181d9070724f3fbc65c7377db03038eb92bd882374daff44940138821

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
target=$(dirname "$here")/src/libxml2.wasm
sources=("$here/parser.c" "$here/c14n.c")
coverage=()
if [ "${1-}" = --coverage ]; then
    target=$(realpath "$2")
    sources+=("$here/coverage.c")
    # --profiling-funcs: llvm-cov finds the functions by their names
    coverage=(-fprofile-instr-generate -fcoverage-mapping --profiling-funcs)
fi

if ! emcc --version 2> /dev/null | grep -qF " $emscripten "; then
    echo "Emscripten $emscripten is not on PATH; source its emsdk_env.sh first" >&2
    exit 1
fi

work=$(mktemp -d)
echo "Building in $work"
cd "$work"
curl --fail --silent --show-error --location --output libxml2.tar.xz \
    "https://download.gnome.org/sources/libxml2/${libxml2%.*}/libxml2-$libxml2.tar.xz"
echo "$sha256  libxml2.tar.xz" | sha256sum --check --quiet
mkdir source
tar --extract --file libxml2.tar.xz --directory source --strip-components 1
for patch in "$here"/*.patch; do
    patch --directory source --strip 1 --fuzz 0 < "$patch"
done

flags=(-O2 -flto -msimd128 -sSTRICT -DNDEBUG)

options=()
for feature in CATALOG DEBUG HTML ICONV ISO8859X MODULES OUTPUT PATTERN PROGRAMS READER REGEXPS RELAXNG SAX1 SCHEMAS TESTS \
    THREADS VALID WRITER XINCLUDE XPATH; do
    options+=("-DLIBXML2_WITH_$feature=OFF")
done
emcmake cmake -S source -B build -G Ninja "${options[@]}" -DLIBXML2_WITH_PUSH=ON -DBUILD_SHARED_LIBS=OFF \
    -DCMAKE_BUILD_TYPE=Release -DCMAKE_C_FLAGS_RELEASE="${flags[*]}" -DCMAKE_C_FLAGS="-include $here/platform.h" \
    -DHAVE_DECL_GETENTROPY=1 > cmake.log || { cat cmake.log; exit 1; }
cmake --build build > build.log || { cat build.log; exit 1; }

# STANDALONE_WASM, --no-entry: src/xml-parser.ts loads the module without the JavaScript of Emscripten.
# --stack-first: a stack overflow traps instead of overwriting data.
# STACK_SIZE: a content model in a DTD can take 17 KB.
# MAXIMUM_MEMORY: for names and open elements. libxml2 stops when there is no more.
# STACK_SIZE, INITIAL_HEAP: src/xml-parser.ts resets all of this memory after each document.
emcc "${sources[@]}" build/libxml2.a -Ibuild -Isource/include "${flags[@]}" "${coverage[@]}" -Wall -Wextra -Wcast-function-type -Werror \
    -sSTANDALONE_WASM --no-entry -sSUPPORT_LONGJMP=0 \
    -sSTACK_SIZE=64KB -Wl,--stack-first -sINITIAL_HEAP=128KB -sALLOW_MEMORY_GROWTH -sMAXIMUM_MEMORY=128MB \
    -o libxml2.wasm

cp libxml2.wasm "$target"
echo "Built $target ($(stat --format %s "$target") bytes)"
