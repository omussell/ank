# AGENTS.md

End-to-end encrypted messaging prototype. Go 1.26; no CI config. README.md is the primary doc.

## Layout

- The Go module is `ank/` (module `ank`), NOT the repo root. Run `go build/test/vet` from `ank/`.
- Entry points: `ank/client` (CLI, one user per config file), `ank/server`, `ank/key_transparency`. Shared code lives in `ank/internal/ank` (blake3 email hashing, sealed-envelope crypto).
- Docs: Markdown sources in `content/` + `doctave.yaml`. GitHub Pages serves the built site from `docs/` on main, so built output must be committed there. Rebuild with: `doctave build && rm -rf docs && mkdir docs && cp -R site/. docs/`. `site/` is gitignored scratch; assets/logo/`.nojekyll` live under `content/_include/`.

## Commands

- Unit: `cd ank && go test ./...` (run `go vet ./...` alongside).
- Integration: `podman-compose up -d` first, then `./integration-test.sh` from repo root. It builds `ank/bin/ank` if missing, sandboxes under `run/itest-$$`, and requires all four endpoints up (:8000/:8001 company1.com, :9000/:9001 company2.org).
- Containers use podman-compose (not docker); images `localhost/ank-server` and `localhost/ank-kt` are built once and reused by all four services.
- Commit messages: end every commit message with `solstice(qwen4:35b-a3b)`.

## Gotchas

- `integration-test.sh` hardcodes KT public-key pins in its generated `domains.json`; changing KT key generation or compose ports breaks it. It registers `itest-alice@company1.com`/`itest-bob@company2.org` against the *shared* KT servers — keep those identities distinct, or runs clobber real KT entries (breaks decryption for real users until re-`register`).
- Server/KT config: port is the first CLI arg (default 8000), env `ANK_ADDR` (default 127.0.0.1) and `ANK_DB` (default `ank.db`). docker-compose passes the port via `command:` and sets the env vars.
- Auth stack (per company, additive to the direct ports): `authelia/<company>/` (configuration.yml + users_database.yml, file backend) and `nginx/<company>/nginx.conf` (forward-auth via `auth_request`; `/keys` + `/key` are public KT routes, no auth_request). Protected apps :8443/:9443, portals :9091/:9092, all on `https://127.0.0.1` — Authelia rejects bare `localhost` as cookie domain (needs a period or IP). Test password `ank-test-password`; users alice/eve (company1), bob (company2); eve has `groups: []` (403 demo). Authelia rules: `POST /messages` bypass (open inbound delivery), group rule for everything else. Certs: `certs/` via mkcert (gitignored; `mkcert -install` for browser trust). Authelia state in `authelia/*/data/` (gitignored). CLI auth: `ank login [EMAIL]` → Authelia `/api/firstfactor`, cookie stored at `~/.ank/sessions/<domain>/<username>.json`; itest sandboxes its own domains.json and uses direct ports only.
- Client config: `-config PATH` (default `~/.ank/config.json`); domains from `~/.ank/domains.json`, resolved via `$HOME` — override HOME to sandbox.
- Gitignored local state: `run/` (demo configs, itest sandbox), `*.db` (`ank/ank.db` is local scratch), `bin/`, `site/`, `opencode.json`. Don't commit these.
- `.gitmodules` references a `site/themes/...olla` submodule that doesn't exist (site/ is gitignored); ignore it.