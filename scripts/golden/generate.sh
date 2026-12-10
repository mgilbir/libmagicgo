#!/bin/sh
# Regenerate testdata/golden/results.tsv from the C libmagic.
#
# The golden file records what libmagic returns for every file in
# testdata/upstream and testdata/regress under several flag sets, both
# through magic_file() and magic_buffer(). TestGolden compares the Go
# package against it, so the comparison needs no C toolchain at test time.
#
# Requirements: a C compiler and a libmagic whose version matches
# magic/VERSION (the output depends on the engine version, not just on the
# magic files). Point LIBMAGIC_PREFIX at its install prefix if it is not
# found by the compiler, e.g.
#
#   LIBMAGIC_PREFIX="$(brew --prefix libmagic)" scripts/golden/generate.sh
#
# The magic files compiled are the ones in magic/Magdir, so the result does
# not depend on the magic database installed with that libmagic.
set -eu

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
CC="${CC:-cc}"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT INT TERM

CFLAGS=""
LDFLAGS=""
if [ -n "${LIBMAGIC_PREFIX:-}" ]; then
	CFLAGS="-I$LIBMAGIC_PREFIX/include"
	LDFLAGS="-L$LIBMAGIC_PREFIX/lib"
fi
# shellcheck disable=SC2086
"$CC" $CFLAGS -o "$TMP/ref" "$ROOT/scripts/golden/ref.c" $LDFLAGS -lmagic

cd "$ROOT"
# Sorted, so that the output is stable.
FILES="$(ls testdata/upstream/*.testfile testdata/regress/*.testfile | LC_ALL=C sort)"

# shellcheck disable=SC2086
LC_ALL=C TZ=UTC "$TMP/ref" "$ROOT/magic/Magdir" $FILES > "$TMP/results.tsv"
mv "$TMP/results.tsv" "$ROOT/testdata/golden/results.tsv"
echo "wrote $(wc -l < testdata/golden/results.tsv | tr -d ' ') cases to testdata/golden/results.tsv"
