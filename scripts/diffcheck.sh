#!/bin/bash

tmpdir=$(mktemp -d) || exit 1
trap 'rm -rf "$tmpdir"' EXIT

scripts/buildtable.pl >"$tmpdir/table.mediawiki" 2> /dev/null || exit 1
diff README.mediawiki "$tmpdir/table.mediawiki" >"$tmpdir/table.diff" ||
    [ "$?" -eq 1 ] || exit 1
grep '^[<>] |' "$tmpdir/table.diff" >"$tmpdir/after.diff" ||
    [ "$?" -eq 1 ] || exit 1
diff -u scripts/diffcheck.expected "$tmpdir/after.diff" || exit 1
echo "README table matches expected table from BIP files"
