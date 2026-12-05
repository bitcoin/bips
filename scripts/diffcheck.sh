#!/bin/bash

tmpdir=$(mktemp -d) || exit 1
trap 'rm -rf "$tmpdir"' EXIT

scripts/buildtable.pl >"$tmpdir/table.mediawiki" 2> /dev/null || exit 1

status=0
diff README.mediawiki "$tmpdir/table.mediawiki" >"$tmpdir/raw.diff" || status=$?
if [ "$status" -gt 1 ]; then
    exit "$status"
fi
sed -n '/^[<>] |/p' "$tmpdir/raw.diff" >"$tmpdir/after.diff" || exit $?

if newdiff=$(diff -u scripts/diffcheck.expected "$tmpdir/after.diff"); then
    echo "README table matches expected table from BIP files"
else
    status=$?
    if [ "$status" -eq 1 ]; then
        grep '^[-+]' <<<"$newdiff"
    fi
    exit "$status"
fi
