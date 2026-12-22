#!/bin/bash

# Tests scripts/hide-bundled-sqlite.sh and scripts/verify-no-sqlite-symbols.sh on a small archive
# shaped like libnavia_core.a: a "SQLite" member, a member that calls it and defines a
# hidden-visibility helper (as rustc does for generic instances), a member outside the SQLite
# group that calls that helper, and the FFI member.
#
# It checks that
#   - the verifier fails on the archive as built and passes after the script ran
#   - the FFI and the hidden helper are still there, and the group's members are one
#   - an app that links the archive and defines its own sqlite3_open_v2 links without a duplicate
#     symbol, in either order, and each side calls its own function
#
# Usage: scripts/test-hide-bundled-sqlite.sh      (needs Xcode's command line tools)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HIDE="$SCRIPT_DIR/hide-bundled-sqlite.sh"
VERIFY="$SCRIPT_DIR/verify-no-sqlite-symbols.sh"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
cd "$WORK"

cat > sqlite.c << 'C'
int sqlite3_open_v2(void) { return 7; }
int sqlite3_close(void) { return 0; }
C
cat > sqlx.c << 'C'
int sqlite3_open_v2(void);
int sqlite3_close(void);
__attribute__((visibility("hidden"))) int hidden_helper(void) { return 1; }
int sqlx_open(void) { return sqlite3_open_v2() + sqlite3_close(); }
C
cat > other.c << 'C'
__attribute__((visibility("hidden"))) int hidden_helper(void);
int sqlx_open(void);
int other_total(void) { return sqlx_open() + hidden_helper(); }
C
cat > ffi.c << 'C'
int other_total(void);
int uniffi_navia_core_total(void) { return other_total(); }
C
cat > app.c << 'C'
int sqlite3_open_v2(void) { return 42; }
int uniffi_navia_core_total(void);
int main(void) { return sqlite3_open_v2() == 42 && uniffi_navia_core_total() == 8 ? 0 : 1; }
C

for source in sqlite sqlx other ffi app; do
    clang -c -arch arm64 "$source.c" -o "$source.o"
done
libtool -static -o libfake.a sqlite.o sqlx.o other.o ffi.o 2>/dev/null

fail() {
    echo "FAIL: $1" >&2
    exit 1
}

if "$VERIFY" libfake.a >/dev/null 2>&1; then
    fail "the verifier passes an archive that exports sqlite3_*"
fi

"$HIDE" libfake.a
"$VERIFY" libfake.a >/dev/null || fail "the verifier still fails the archive after the hide script"
nm -gU libfake.a | grep -q ' _uniffi_navia_core_total$' || fail "the FFI symbol is gone"
nm -gU libfake.a | grep -q ' _hidden_helper$' || fail "the hidden helper became local"
[ "$(ar t libfake.a | grep -c 'navia_sqlite.o')" -eq 1 ] || fail "the group is not one member"
ar t libfake.a | grep -qx 'sqlite.o' && fail "the SQLite member is still in the archive"

# Idempotent: a second run finds nothing to hide.
"$HIDE" libfake.a | grep -q 'nothing to hide' || fail "a second run still finds SQLite"

# The archive before the app and after it; each link would be a duplicate symbol without the fix.
clang -arch arm64 -Wl,-force_load,libfake.a app.o -o app_first || fail "app after the archive does not link"
clang -arch arm64 app.o -Wl,-force_load,libfake.a -o app_last || fail "app before the archive does not link"
./app_first || fail "app_first called the wrong sqlite3_open_v2"
./app_last || fail "app_last called the wrong sqlite3_open_v2"

echo "OK: hide-bundled-sqlite.sh and verify-no-sqlite-symbols.sh"
