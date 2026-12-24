#!/usr/bin/env bash
# Integration test for the ank prototype against a running docker-compose stack
# (company1.com on :8000/:8001, company2.org on :9000/:9001).
set -euo pipefail

cd "$(dirname "$0")"

ANK=ank/bin/ank
[ -x "$ANK" ] || (cd ank && go build -o bin/ank ./client)

SANDBOX="run/itest-$$"
mkdir -p "$SANDBOX/.ank"
trap 'rm -rf "$SANDBOX"' EXIT
cat >"$SANDBOX/.ank/domains.json" <<'EOF'
{
  "company1.com": {"server": "http://localhost:8000", "kt": "http://localhost:8001", "kt_public_key": "OBRw0FmkPQr5KjKq7w5Th9sXDzwyF6xvggSjE5bEtE0="},
  "company2.org": {"server": "http://localhost:9000", "kt": "http://localhost:9001", "kt_public_key": "Bst9NJ1Tp5MnEMtny9SNFTzhaf56MYaTghSq7BlCxpc="}
}
EOF
export HOME="$SANDBOX"

pass=0
fail=0

check() { # description, expected grep pattern, output
	if printf '%s\n' "$3" | grep -q "$2"; then
		echo "PASS: $1"
		pass=$((pass + 1))
	else
		echo "FAIL: $1"
		printf '%s\n' "$3" | sed 's/^/    /'
		fail=$((fail + 1))
	fi
}

for url in http://localhost:8000 http://localhost:8001 http://localhost:9000 http://localhost:9001; do
	if ! curl -s -m 3 -o /dev/null "$url/"; then
		echo "stack not reachable at $url (run: podman-compose up -d)"
		exit 1
	fi
done

MSG_AB="ab-$(date +%s)-$$"
MSG_BA="ba-$(date +%s)-$$"
ALICE_CFG="$SANDBOX/alice.json"
BOB_CFG="$SANDBOX/bob.json"

"$ANK" -config "$ALICE_CFG" register itest-alice@company1.com >/dev/null
"$ANK" -config "$BOB_CFG" register itest-bob@company2.org >/dev/null
check "register alice and bob" "itest-bob@company2.org" "$("$ANK" -config "$BOB_CFG" whoami)"

"$ANK" -config "$ALICE_CFG" send --to itest-bob@company2.org --message "$MSG_AB" >/dev/null
out=$("$ANK" -config "$BOB_CFG" read)
check "alice -> bob delivered and verified" "itest-alice@company1.com (verified): $MSG_AB" "$out"

lines=$(printf '%s\n' "$out" | grep -c .)
check "default read shows only latest message" "^1$" "$lines"

today=$(date -u +%Y-%m-%d)
out=$("$ANK" -config "$BOB_CFG" read -range "$today,$today")
check "read -range includes today" "itest-alice@company1.com (verified): $MSG_AB" "$out"
out=$("$ANK" -config "$BOB_CFG" read -range "2000-01-01,2000-01-02")
check "read -range excludes other days" "no messages" "$out"

set +e
err=$("$ANK" -config "$BOB_CFG" read -range bogus 2>&1)
set -e
check "read -range rejects malformed range" "range must be START,END" "$err"

BADPIN_HOME="$SANDBOX/badpin"
mkdir -p "$BADPIN_HOME/.ank"
sed 's/OBRw0FmkPQr5KjKq7w5Th9sXDzwyF6xvggSjE5bEtE0=/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=/' "$SANDBOX/.ank/domains.json" >"$BADPIN_HOME/.ank/domains.json"
out=$(HOME="$BADPIN_HOME" "$ANK" -config "$BOB_CFG" read)
check "wrong KT pin downgrades to unverified" "itest-alice@company1.com (unverified): $MSG_AB" "$out"

"$ANK" -config "$BOB_CFG" send --to itest-alice@company1.com --message "$MSG_BA" >/dev/null
out=$("$ANK" -config "$ALICE_CFG" read)
check "bob -> alice delivered and verified" "itest-bob@company2.org (verified): $MSG_BA" "$out"

set +e
err=$("$ANK" -config "$ALICE_CFG" send --to ghost@company1.com --message x 2>&1)
set -e
check "send to unregistered user rejected" "no public key for ghost@company1.com" "$err"

echo "$pass passed, $fail failed"
[ "$fail" -eq 0 ]