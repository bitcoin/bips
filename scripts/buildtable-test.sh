#!/usr/bin/env bash
set -euo pipefail
script_dir=$(cd -- "$(dirname -- "$0")" && pwd)
test_dir=$(mktemp -d)
trap 'rm -rf "$test_dir"' EXIT
for ext in md mediawiki; do
    if [ "$ext" = md ]; then open='```'; close='```'; else open='<pre>'; close='</pre>'; fi
    printf '%s\n' "$open" '  BIP: 9999' '  Title: Preamble fixture' '  Authors: Test Author <test@example.com>' '  Status: Draft' '  Type: Informational' '  Assigned: 2026-11-22' '  License: CC0-1.0' > "$test_dir/bip-9999.$ext"
    if (cd "$test_dir" && perl "$script_dir/buildtable.pl" > /dev/null 2>error); then
        echo "Accepted unterminated $ext preamble" >&2
        exit 1
    fi
    grep -q 'Unterminated preamble' "$test_dir/error"
    printf '%s\n' "$close" >> "$test_dir/bip-9999.$ext"
    (cd "$test_dir" && perl "$script_dir/buildtable.pl" > /dev/null)
    rm "$test_dir/bip-9999.$ext"
done
