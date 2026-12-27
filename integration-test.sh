#!/usr/bin/env bash
# Integration test for the ank prototype against the running docker-compose stack,
# through the real NGINX + Authelia path: company1.com via https://127.0.0.1:8443,
# company2.org via https://127.0.0.1:9443 (portals :9091/:9092).
#
# Prerequisites: podman-compose up -d, and mkcert -install (the CLI verifies the
# proxy certificate against the system trust store).
#
# The itest identities get temporary Authelia accounts for the duration of the
# run (appended to authelia/<company>/users_database.yml, restored on exit).
set -euo pipefail

cd "$(dirname "$0")"

ANK=ank/bin/ank
[ -x "$ANK" ] || (cd ank && go build -o bin/ank ./client)
TOTP=ank/bin/totp
[ -x "$TOTP" ] || (cd ank && go build -o bin/totp ./cmd/totp)
# Web client crypto module (nginx serves web/ live from the repo mount).
[ -f web/ank.wasm ] || (cd ank && GOOS=js GOARCH=wasm go build -o ../web/ank.wasm ./web)
[ -f web/wasm_exec.js ] || cp "$(go env GOROOT)/lib/wasm/wasm_exec.js" web/wasm_exec.js

SANDBOX="run/itest-$$"
mkdir -p "$SANDBOX/.ank"

for url in https://127.0.0.1:8443/ https://127.0.0.1:9443/; do
	if ! curl -sk -m 3 -o /dev/null "$url"; then
		echo "stack not reachable at $url (run: podman-compose up -d; also: mkcert -install)"
		exit 1
	fi
done

# Temporary Authelia accounts for the itest identities (password: ank-test-password).
HASH='$argon2id$v=19$m=65536,t=3,p=4$ZxdY9LkbHFFAfuZVisrT0A$F0+0tWjbee9Nx24J7/3uo0WqRiE+J/2cxv5UjXsdpFg'
for c in company1 company2; do
	cp "authelia/$c/users_database.yml" "$SANDBOX/users_database-$c.yml"
done
restore() {
	for c in company1 company2; do
		[ -f "$SANDBOX/users_database-$c.yml" ] && cp "$SANDBOX/users_database-$c.yml" "authelia/$c/users_database.yml"
	done
	podman-compose stop authelia-company1 authelia-company2 nginx-company1 nginx-company2 >/dev/null 2>&1 || true
	podman-compose start authelia-company1 authelia-company2 nginx-company1 nginx-company2 >/dev/null 2>&1 || true
	rm -rf "$SANDBOX"
}
trap restore EXIT

# The committed yml files have no trailing newline; add one before appending.
printf '\n' >>authelia/company1/users_database.yml
cat >>authelia/company1/users_database.yml <<EOF
  itest-alice:
    disabled: false
    displayname: 'ITest Alice'
    password: '$HASH'
    email: 'itest-alice@company1.com'
    groups:
      - 'company1-users'
EOF
printf '\n' >>authelia/company2/users_database.yml
cat >>authelia/company2/users_database.yml <<EOF
  itest-bob:
    disabled: false
    displayname: 'ITest Bob'
    password: '$HASH'
    email: 'itest-bob@company2.org'
    groups:
      - 'company2-users'
EOF
# nginx caches the authelia upstream IP, so bounce both when authelia reloads
# its user file. stop+start (not restart) keeps podman-compose's dependency
# ordering happy.
podman-compose stop authelia-company1 authelia-company2 nginx-company1 nginx-company2 >/dev/null
podman-compose start authelia-company1 authelia-company2 nginx-company1 nginx-company2 >/dev/null
ready=0
for _ in $(seq 1 30); do
	if curl -sk -m 2 -o /dev/null https://127.0.0.1:9091/ && curl -sk -m 2 -o /dev/null https://127.0.0.1:9443/; then
		ready=1
		break
	fi
	sleep 1
done
[ "$ready" -eq 1 ] || { echo "authelia/nginx did not come back up"; exit 1; }

cat >"$SANDBOX/.ank/domains.json" <<'EOF'
{
  "company1.com": {"server": "https://127.0.0.1:8443", "kt": "https://127.0.0.1:8443", "kt_public_key": "OBRw0FmkPQr5KjKq7w5Th9sXDzwyF6xvggSjE5bEtE0=", "authelia": "https://127.0.0.1:9091"},
  "company2.org": {"server": "https://127.0.0.1:9443", "kt": "https://127.0.0.1:9443", "kt_public_key": "Bst9NJ1Tp5MnEMtny9SNFTzhaf56MYaTghSq7BlCxpc=", "authelia": "https://127.0.0.1:9092"}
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

MSG_AB="ab-$(date +%s)-$$"
MSG_BA="ba-$(date +%s)-$$"
ALICE_CFG="$SANDBOX/alice.json"
BOB_CFG="$SANDBOX/bob.json"
# Login resolves the company from the config email, so seed it before logging in.
printf '{"email":"itest-alice@company1.com"}\n' >"$ALICE_CFG"
printf '{"email":"itest-bob@company2.org"}\n' >"$BOB_CFG"

# The Authelia policy is two_factor: enroll TOTP for the itest identities, then
# log in with a fresh code. The registration code is burned by the reuse
# policy, so login uses the next step's code.
enroll_itest() { # config username notifier-file; prints the base32 secret
	local cfg=$1 user=$2 notify=$3 out secret code
	out=$("$ANK" -config "$cfg" enroll-totp --username "$user" --password ank-test-password --otc-file "$notify") || return 1
	secret=$(printf '%s\n' "$out" | awk '/^base32_secret:/ {print $2}')
	[ -n "$secret" ] || { printf '%s\n' "$out"; return 1; }
	code=$("$TOTP" -secret "$secret")
	"$ANK" -config "$cfg" enroll-verify --code "$code" >/dev/null || return 1
	printf '%s' "$secret"
}
login_with_totp() { # config username secret
	local cfg=$1 user=$2 secret=$3 code
	code=$("$TOTP" -secret "$secret" -count 2 | sed -n 2p)
	"$ANK" -config "$cfg" login --username "$user" --password ank-test-password --totp "$code" >/dev/null
}
ALICE_SECRET=$(enroll_itest "$ALICE_CFG" itest-alice authelia/company1/data/notification.txt) || { echo "alice TOTP enrollment failed"; exit 1; }
BOB_SECRET=$(enroll_itest "$BOB_CFG" itest-bob authelia/company2/data/notification.txt) || { echo "bob TOTP enrollment failed"; exit 1; }

set +e
err=$("$ANK" -config "$ALICE_CFG" login --username itest-alice --password ank-test-password </dev/null 2>&1)
set -e
check "login without TOTP code fails" "TOTP code: not provided" "$err"

set +e
err=$("$ANK" -config "$ALICE_CFG" login --username itest-alice --password ank-test-password --totp 000000 </dev/null 2>&1)
set -e
check "wrong TOTP code rejected" "TOTP rejected" "$err"

login_with_totp "$ALICE_CFG" itest-alice "$ALICE_SECRET"
login_with_totp "$BOB_CFG" itest-bob "$BOB_SECRET"

"$ANK" -config "$ALICE_CFG" register itest-alice@company1.com >/dev/null
"$ANK" -config "$BOB_CFG" register itest-bob@company2.org >/dev/null
check "register alice and bob" "itest-bob@company2.org" "$("$ANK" -config "$BOB_CFG" whoami)"

# KT registration is vouched by Authelia; key lookups stay public.
code=$(curl -sk -o /dev/null -w '%{http_code}' -X POST https://127.0.0.1:8443/keys -H 'Content-Type: application/json' -d '{"email":"stranger@company1.com","public_key":"x"}')
check "KT registration requires auth" "^302$" "$code"
code=$(curl -sk -o /dev/null -w '%{http_code}' https://127.0.0.1:8443/keys/deadbeef)
check "KT lookup stays public" "^404$" "$code"

# Every ank route must bounce unauthenticated requests (302 to the portal),
# except the documented bypass (POST /messages) and the public KT routes.
code=$(curl -sk -o /dev/null -w '%{http_code}' -X POST https://127.0.0.1:8443/users -H 'Content-Type: application/json' -d '{"email_hash":"deadbeef"}')
check "unauth POST /users bounced" "^302$" "$code"
code=$(curl -sk -o /dev/null -w '%{http_code}' https://127.0.0.1:8443/users/deadbeef)
check "unauth GET /users bounced" "^302$" "$code"
code=$(curl -sk -o /dev/null -w '%{http_code}' https://127.0.0.1:8443/messages/deadbeef)
check "unauth GET /messages bounced" "^302$" "$code"
code=$(curl -sk -o /dev/null -w '%{http_code}' -X POST https://127.0.0.1:8443/messages -H 'Content-Type: application/json' -d '{"recipient_hash":"deadbeef","ciphertext":"x"}')
check "POST /messages bypass reaches server" "^404$" "$code"
code=$(curl -sk -o /dev/null -w '%{http_code}' -X POST https://127.0.0.1:8443/keys/confirm -H 'Content-Type: application/json' -d '{}')
check "unauth POST /keys/confirm bounced" "^302$" "$code"
code=$(curl -sk -o /dev/null -w '%{http_code}' -X POST https://127.0.0.1:8443/keys/revoke -H 'Content-Type: application/json' -d '{}')
check "unauth POST /keys/revoke bounced" "^302$" "$code"
code=$(curl -sk -o /dev/null -w '%{http_code}' https://127.0.0.1:9443/users/deadbeef)
check "company2 unauth GET /users bounced" "^302$" "$code"
code=$(curl -sk -o /dev/null -w '%{http_code}' -X POST https://127.0.0.1:9443/messages -H 'Content-Type: application/json' -d '{"recipient_hash":"deadbeef","ciphertext":"x"}')
check "company2 POST /messages bypass reaches server" "^404$" "$code"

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
mkdir -p "$BADPIN_HOME/.ank/sessions/company2.org"
cp "$HOME/.ank/sessions/company2.org/itest-bob.json" "$BADPIN_HOME/.ank/sessions/company2.org/"
sed 's/OBRw0FmkPQr5KjKq7w5Th9sXDzwyF6xvggSjE5bEtE0=/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=/' "$SANDBOX/.ank/domains.json" >"$BADPIN_HOME/.ank/domains.json"
out=$(HOME="$BADPIN_HOME" "$ANK" -config "$BOB_CFG" read)
check "wrong KT pin downgrades to unverified" "itest-alice@company1.com (unverified): $MSG_AB" "$out"

"$ANK" -config "$BOB_CFG" send --to itest-alice@company1.com --message "$MSG_BA" >/dev/null
out=$("$ANK" -config "$ALICE_CFG" read)
check "bob -> alice delivered and verified" "itest-bob@company2.org (verified): $MSG_BA" "$out"

# Key rotation: KT gets the new key; mail sent before rotation stays readable.
"$ANK" -config "$ALICE_CFG" rotate >/dev/null
out=$("$ANK" -config "$ALICE_CFG" read)
check "pre-rotation mail readable via keyring" "itest-bob@company2.org (verified): $MSG_BA" "$out"
MSG_AB2="ab2-$(date +%s)-$$"
"$ANK" -config "$ALICE_CFG" send --to itest-bob@company2.org --message "$MSG_AB2" >/dev/null
out=$("$ANK" -config "$BOB_CFG" read)
check "rotate then send stays verified" "itest-alice@company1.com (verified): $MSG_AB2" "$out"

# KT server-side identity enforcement and revocation, via the direct port
# (the server requires Remote-Email to match the body email; the proxy adds
# Authelia vouching on top).
code=$(curl -s -o /dev/null -w '%{http_code}' -X POST http://127.0.0.1:8001/keys -H 'Content-Type: application/json' -H 'Remote-Email: itest-alice@company1.com' -d '{"email":"itest-bob@company2.org","public_key":"x"}')
check "KT registration rejects cross-email identity" "^403$" "$code"
code=$(curl -s -o /dev/null -w '%{http_code}' -X POST http://127.0.0.1:8001/keys/confirm -H 'Content-Type: application/json' -H 'Remote-Email: itest-alice@company1.com' -d '{"email":"itest-alice@company1.com","public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","proof":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}')
check "KT confirm rejects bad proof" "^403$" "$code"
code=$(curl -s -o /dev/null -w '%{http_code}' -X POST http://127.0.0.1:8001/keys/revoke -H 'Content-Type: application/json' -H 'Remote-Email: itest-bob@company2.org' -d '{"email":"itest-alice@company1.com"}')
check "KT revoke rejects cross-email identity" "^403$" "$code"
code=$(curl -s -o /dev/null -w '%{http_code}' -X POST http://127.0.0.1:8001/keys/revoke -H 'Content-Type: application/json' -H 'Remote-Email: itest-alice@company1.com' -d '{"email":"itest-alice@company1.com"}')
check "KT revoke with matching identity" "^200$" "$code"

set +e
err=$("$ANK" -config "$BOB_CFG" send --to itest-alice@company1.com --message x 2>&1)
set -e
check "send to revoked key rejected" "recipient key for itest-alice@company1.com is revoked" "$err"

# Re-registering clears the revocation and restores delivery.
"$ANK" -config "$ALICE_CFG" register itest-alice@company1.com >/dev/null
"$ANK" -config "$BOB_CFG" send --to itest-alice@company1.com --message "$MSG_BA" >/dev/null
out=$("$ANK" -config "$ALICE_CFG" read)
check "re-registration clears revocation" "itest-bob@company2.org (verified): $MSG_BA" "$out"

set +e
err=$("$ANK" -config "$ALICE_CFG" send --to ghost@company1.com --message x 2>&1)
set -e
check "send to unregistered user rejected" "no public key for ghost@company1.com" "$err"

# Append-only KT log: public audit endpoints, and head/entries grow on rotation
# (independent auditors fetch the log + signed head without auth).
log_before=$(curl -sk https://127.0.0.1:8443/keys/log | jq '.entries | length')
head_before=$(curl -sk https://127.0.0.1:8443/keys/head | jq -r .seq)
"$ANK" -config "$ALICE_CFG" rotate >/dev/null
log_after=$(curl -sk https://127.0.0.1:8443/keys/log | jq '.entries | length')
head_after=$(curl -sk https://127.0.0.1:8443/keys/head | jq -r .seq)
if [ "$head_after" -gt "$head_before" ] && [ "$log_after" -eq $((log_before + 1)) ]; then grew=true; else grew=false; fi
check "KT log head and entries grow across rotation" "^true$" "$grew"
code=$(curl -sk -o /dev/null -w '%{http_code}' https://127.0.0.1:8443/keys/head)
check "KT head endpoint public" "^200$" "$code"
code=$(curl -sk -o /dev/null -w '%{http_code}' https://127.0.0.1:8443/keys/log)
check "KT log endpoint public" "^200$" "$code"
digest=$(curl -sk https://127.0.0.1:8443/keys/log | jq -r '(.entries | last).email_hash')
code=$(curl -sk -o /dev/null -w '%{http_code}' "https://127.0.0.1:8443/keys/$digest/history")
check "KT per-user history endpoint public" "^200$" "$code"

# Web client: the app page and wasm are public statics; the Authelia login
# API is proxied same-origin; the open cross-company endpoints the app uses
# (POST /messages, KT reads) carry CORS.
code=$(curl -sk -o /dev/null -w '%{http_code}' https://127.0.0.1:8443/app/)
check "web app served" "^200$" "$code"
code=$(curl -sk -o /dev/null -w '%{http_code}' https://127.0.0.1:8443/app/ank.wasm)
check "web wasm served" "^200$" "$code"
code=$(curl -sk -o /dev/null -w '%{http_code}' -X POST https://127.0.0.1:8443/authelia/api/firstfactor -H 'Content-Type: application/json' -d '{"username":"itest-alice","password":"ank-test-password","keepMeSignedIn":true}')
check "web login API proxied" "^200$" "$code"
code=$(curl -sk -o /dev/null -w '%{http_code}' -X OPTIONS https://127.0.0.1:8443/messages)
check "messages preflight handled" "^204$" "$code"
acao=$(curl -sk -D - -o /dev/null https://127.0.0.1:9443/key | tr -d '\r' | grep -i '^access-control-allow-origin:' | awk '{print $2}')
check "KT CORS open to web clients" "^\*$" "$acao"

echo "$pass passed, $fail failed"
[ "$fail" -eq 0 ]