#!/bin/sh
# Sync the magic(5) definitions and the conformance test corpus from the
# upstream file(1) project (https://github.com/file/file).
#
# Usage: scripts/update-magic.sh [REF]
#
#   REF  a git tag, branch or commit of the upstream repository.
#        "latest" (the default) resolves to the newest FILE5_* release tag.
#
# Files written:
#   magic/Magdir/*          magic fragments, exactly the set listed in the
#                           upstream magic/Makefile.am (plus Header and
#                           Localstuff), which is what upstream compiles
#                           into magic.mgc
#   magic/COPYING           upstream license, kept alongside the data
#   magic/VERSION           the ref and commit the data was taken from
#   testdata/upstream/*     upstream tests (*.testfile, *.result, *.magic,
#                           *.flags)
set -eu

REPO="${FILE_REPO:-https://github.com/file/file.git}"
REF="${1:-latest}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"

if [ "$REF" = "latest" ]; then
	REF="$(git ls-remote --tags --refs "$REPO" 'FILE5_*' |
	    sed 's|.*refs/tags/||' | sort -t_ -k2 -n | tail -n 1)"
	[ -n "$REF" ] || { echo "cannot resolve latest tag" >&2; exit 1; }
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT INT TERM

echo "Fetching $REPO at $REF"
git -C "$TMP" init -q src
git -C "$TMP/src" remote add origin "$REPO"
git -C "$TMP/src" fetch -q --depth 1 origin "$REF"
git -C "$TMP/src" checkout -q FETCH_HEAD
SRC="$TMP/src"
COMMIT="$(git -C "$SRC" rev-parse HEAD)"

# Magic fragments: use the list from Makefile.am so that we load exactly what
# upstream ships in magic.mgc.
FRAGMENTS="$(sed -n 's|^\$(MAGIC_\(FRAGMENT_\)\{0,1\}DIR)/\([^ \\]*\).*|\2|p' \
    "$SRC/magic/Makefile.am" | sed 's|^Magdir/||' | grep -v '^scripts/')"
[ -n "$FRAGMENTS" ] || { echo "no fragments found in Makefile.am" >&2; exit 1; }

rm -rf "$ROOT/magic/Magdir"
mkdir -p "$ROOT/magic/Magdir"
for f in $FRAGMENTS; do
	if [ -f "$SRC/magic/Magdir/$f" ]; then
		cp "$SRC/magic/Magdir/$f" "$ROOT/magic/Magdir/$f"
	elif [ -f "$SRC/magic/$f" ]; then
		cp "$SRC/magic/$f" "$ROOT/magic/Magdir/$f"
	else
		echo "warning: fragment $f listed but not found" >&2
	fi
done
cp "$SRC/COPYING" "$ROOT/magic/COPYING"
printf 'ref: %s\ncommit: %s\nrepository: %s\n' "$REF" "$COMMIT" "$REPO" \
    > "$ROOT/magic/VERSION"

rm -rf "$ROOT/testdata/upstream"
mkdir -p "$ROOT/testdata/upstream"
for f in "$SRC"/tests/*.testfile "$SRC"/tests/*.result \
    "$SRC"/tests/*.magic "$SRC"/tests/*.flags; do
	[ -f "$f" ] && cp "$f" "$ROOT/testdata/upstream/"
done
cp "$SRC/COPYING" "$ROOT/testdata/upstream/COPYING"

echo "Synced $(ls "$ROOT/magic/Magdir" | wc -l | tr -d ' ') magic files and" \
    "$(ls "$ROOT/testdata/upstream" | grep -c '\.testfile$') tests from $REF ($COMMIT)"
