# <img src="docs/brand/alertmux-mark.svg" alt="" width="40" height="40" align="absmiddle"> Alertmux

Alertmux is an SMTP relay for printers, scanners, NAS boxes, UPSes and legacy apps that can only speak plain SMTP.
It accepts mail on port 25 (or any port) and delivers it upstream with **OAuth2**:

- **Microsoft 365** via Graph `sendMail`, with a client secret or certificate. Mailboxes don't need
  SMTP AUTH or Basic auth.
- **Google Workspace** via the SMTP relay service (`smtp-relay.gmail.com`, app password or IP allowlist)
  or `smtp.gmail.com` with XOAUTH2 using a service account with domain-wide delegation.

It can also post a summary of each email (subject, sender, readable body, attachment names) to a chat
channel, which suits device alerts:

- **Microsoft Teams** via a Workflows webhook.
- **Slack** via an incoming webhook or a bot token (`chat:write`).

It replaces a Postfix VM and config files with a **web admin UI**:

- destinations
- routing rules
- SMTP settings
- relay users (logins on ports 587 and 465)
- a live **message log** with per-attempt upstream errors and a retry button
- a live **event log**, streamed over Server-Sent Events

It ships as a small Docker image: one Go binary with the admin UI built in. It needs a host that can accept
raw TCP for SMTP (a Docker host, or a container platform with TCP ingress), so HTTP-only serverless
platforms won't work.

## Install (Docker)

Install from the published image rather than building it yourself. Images for `linux/amd64` and
`linux/arm64` are on GitHub Container Registry as `ghcr.io/makizm/alertmux`, with these tags:

| Tag | Moves when | Use it for |
|---|---|---|
| `0.2` (`X.Y`) | a patch release in that line | Normal installs: you get fixes, and you choose when to move to the next minor version |
| `0.2.0` (`X.Y.Z`) | never | Exact, reproducible deployments |
| `latest` | every release | Trying it out. An upgrade can bring a new minor version without warning |
| `edge` | every push to `main` | Testing unreleased changes |

The examples below pin `0.2`. Check the [releases](https://github.com/makizm/alertmux/releases) for the
newest version.

**With Docker Compose** (recommended):

```bash
mkdir alertmux && cd alertmux
curl -fsSLO https://raw.githubusercontent.com/makizm/alertmux/main/docker-compose.yml
curl -fsSL https://raw.githubusercontent.com/makizm/alertmux/main/.env.example -o .env
```

Set `ADMIN_PASSWORD` in `.env`, then write a random `SECRET_KEY` into it:

```bash
sed -i.bak "s|^SECRET_KEY=.*|SECRET_KEY=$(openssl rand -base64 32)|" .env && rm .env.bak
```

The key stays in `.env`, so every later restart and upgrade reuses it. Start the relay:

```bash
docker compose up -d
```

Alertmux is meant to run on a local network. A new install serves the admin UI over HTTPS with a
self-signed certificate, so your browser warns until you trust it. To use your own certificates for
HTTPS and SMTP, upload them or generate a CSR in Settings; see [Certificates](docs/hosting.md#certificates).

**With plain Docker:** write the settings to an env file first, so the key is saved before the
container starts and you can pass the same file again when you upgrade:

```bash
umask 077 && printf 'ADMIN_PASSWORD=%s\nSECRET_KEY=%s\n' 'a-long-admin-password' "$(openssl rand -base64 32)" > alertmux.env
```

```bash
docker run -d --name alertmux --restart unless-stopped --env-file alertmux.env \
  -p 25:25 -p 587:587 -p 465:465 -p 8080:8080 -v alertmux-data:/data \
  ghcr.io/makizm/alertmux:0.2
```

Don't generate the key inline (`-e SECRET_KEY="$(openssl rand -base64 32)"`): the key is then stored
only inside that container, and you lose it when you remove the container to upgrade. Keep
`alertmux.env` and back it up along with the volume.

**First steps**

1. Open https://localhost:8080, accept the self-signed certificate, and sign in with `ADMIN_PASSWORD`.
   This includes installs upgraded from a version without HTTPS: bookmarks and health checks need https://.
   Behind a reverse proxy that handles HTTPS, start the container with `HTTPS=off` instead.
2. Go to **Destinations & routing**, add Microsoft 365 or Google Workspace, then click **Test**.
3. In **Settings**, set the allowed client networks, the sender policy and the hostname.
4. Point devices at `<host>:25` (relay: plain SMTP, STARTTLS optional, no login). Devices that log in with a
   relay user use `<host>:587` (STARTTLS required) or `<host>:465` (SMTPS). All three ports are on by default
   and switched in **Settings → TLS / SSL** (see [SMTP ports and TLS](docs/hosting.md#smtp-ports-and-tls)).
5. Use **Test send** to verify, then watch **Messages**.

**Upgrading.** Settings, credentials and queued mail live in the `/data` volume and are kept, as long as
the new container gets the same `SECRET_KEY`.

- **Patch releases** (for example `0.2.0` to `0.2.1`) arrive on the same pinned tag; pull and recreate.
- **A new minor version** (for example `0.2` to `0.3`): read its release notes, then change the tag.

With Compose, set the tag in `RELAY_IMAGE` in `.env` if it's changing, then run:

```bash
docker compose pull && docker compose up -d
```

Don't add `-v` to `docker compose down`: that deletes the volume.

With plain Docker, pull the image, then remove and recreate the container with the same `--env-file` and
volume (change `0.2` in both commands when you move to a new minor version):

```bash
docker pull ghcr.io/makizm/alertmux:0.2
```
```bash
docker stop alertmux && docker rm alertmux
```
```bash
docker run -d --name alertmux --restart unless-stopped --env-file alertmux.env \
  -p 25:25 -p 587:587 -p 465:465 -p 8080:8080 -v alertmux-data:/data \
  ghcr.io/makizm/alertmux:0.2
```

**Started with an inline key?** If you ran the older instructions with
`-e SECRET_KEY="$(openssl rand -base64 32)"`, copy the key out of the running container **before** you
remove it, and save it to `alertmux.env`:

```bash
docker inspect alertmux --format '{{range .Config.Env}}{{println .}}{{end}}' | grep -E '^(ADMIN_PASSWORD|SECRET_KEY)=' > alertmux.env && chmod 600 alertmux.env
```

Then upgrade as above. If the old container is already gone, the settings are still in the volume but the
stored client secrets and keys can't be decrypted: start with a new key and re-enter them under
**Destinations & routing**.

**From source:** clone the repo, `cp .env.example .env`, then `docker compose up -d --build`.

Setup guides: [Microsoft Entra / Graph](docs/entra.md) · [Google Workspace](docs/google.md) · [Teams & Slack](docs/teams-slack.md) · [Hosting options](docs/hosting.md) · [Roadmap](docs/roadmap.md)

## How it works

```
device ──SMTP 25/587/465──▶ listener ──▶ policy (IP allowlist, login, allowed senders, size)
                                   │
                                   ▼
                     routing rules → destination(s)  ──▶ SQLite queue + spool (/data)
                                                              │ worker (retries, backoff, Retry-After)
                  ┌──────────────────────┬────────────────────┴──────┬─────────────────────────┐
                  ▼                      ▼                           ▼                         ▼
       Microsoft Graph sendMail   Google SMTP (587)        Teams channel             Slack channel
       (client credentials,       (app password / IP /     (Workflows webhook,       (incoming webhook or
        per cloud)                 XOAUTH2)                 Adaptive Card)            bot chat.postMessage)
```

- A message is accepted (`250 queued as <id>`) only once it is stored. Delivery happens asynchronously,
  and the queue survives restarts.
- Temporary failures (429/5xx, SMTP 4xx, network errors) are retried with exponential backoff up to
  *Max attempts*. Permanent failures (bad credentials, access denied, 5xx) fail right away.
- Rejections at SMTP time:
  - `554` client IP not allowed
  - `530` STARTTLS or login required (port 587 / 465)
  - `550` sender not allowed
  - `552` too large for the routed destination
  - `451` no destination configured (a temporary error, so devices retry after you fix it)
- **Routing**: ordered rules match on sender, sender domain and recipient domain. All matching rules' destinations
  get a copy (fan-out) until a *Stop here* rule matches. Otherwise the default destination is used.
  For example, `ups@contoso.com` can go to a mailbox *and* a Teams channel *and* Slack. Each destination
  is retried and logged on its own. A message where some destinations succeeded and others failed shows as `partial`.
- Adding a destination type is one entry in `Kinds` (`internal/destinations/registry.go`) plus a type
  implementing the `Destination` interface (`Deliver` and `Test`).

## Configuration

Environment variables (everything else is set in the UI):

| Variable | Default | |
|---|---|---|
| `ADMIN_PASSWORD` | (required) | Admin UI password, min 8 chars |
| `SECRET_KEY` | generated into `/data/secret.key` | Encrypts stored credentials (AES-256-GCM) and signs sessions |
| `DATA_DIR` | `./data` (`/data` in Docker) | SQLite DB + message spool |
| `HTTP_PORT` / `HTTP_HOST` | `8080` / `0.0.0.0` | Admin UI |
| `SMTP_HOST` | `0.0.0.0` | Address all three SMTP ports bind (every interface, IPv4 and IPv6, by default) |
| `SMTP_PORT` | `25` | SMTP port. docker-compose publishes the same port on the host (the old `SMTP_HOST_PORT` still works and wins when set) |
| `SUBMISSION_HOST_PORT` / `SMTPS_HOST_PORT` | `587` / `465` | docker-compose only: the host ports submission and SMTPS are published on. Inside the container they always listen on 587 and 465 |
| `HTTPS` | (unset) | Web admin UI only; SMTP isn't affected. `off`: serve the admin UI over plain HTTP, for running behind a reverse proxy that handles HTTPS. `self-signed`: serve the self-signed certificate whatever is assigned to HTTPS in Settings, the way back in after a bad certificate. Unset: HTTPS with the certificate assigned in Settings → TLS / SSL (self-signed by default) |
| `TRUST_PROXY` | `false` | Trust `X-Forwarded-For/Proto` from a reverse proxy |
| `COOKIE_SECURE` | `auto` | `auto` / `always` / `never` |

Logs: system events also go to stdout as JSON lines for your log collector.

## Current limits

- Relay users log in on 587 or 465 only, never on 25. Ports are set by the Docker port mapping, not in the UI.
- Microsoft Graph caps messages at about 3 MB raw. Larger messages would need Graph's upload-session flow, or
  offloading attachments to S3 (see the [roadmap](docs/roadmap.md)).
- Teams and Slack posts list attachment names but don't carry the files.
- Single replica (SQLite).
- One admin password, with no per-user admin accounts.

## Development

Requires Go (version in `go.mod`).

```bash
go test ./...                          # unit + end-to-end tests against mock upstreams
go run ./cmd/mockupstream 4010 &       # fake Microsoft login + Graph, Teams and Slack
DATA_DIR=./data/dev ADMIN_PASSWORD=devpassword123 SMTP_PORT=2525 DEV_SUBMISSION_PORT=2587 DEV_SMTPS_PORT=2465 UI_DIR=./web/public go run ./cmd/alertmux
go run ./cmd/sendtest -port 2525 -to someone@contoso.com
go run ./cmd/sendtest -port 2525 -sample rich -name "UPS Rack 4"   # HTML, embedded images, CSV + PDF
go build -o alertmux ./cmd/alertmux    # single binary, UI included
```

`DEV_SUBMISSION_PORT` and `DEV_SMTPS_PORT` move the submission and SMTPS listeners off 587 and 465, for
development and tests only; containers always use 587 and 465.

The UI files in `web/public` are embedded in the binary at build time. For UI work, set `UI_DIR=./web/public`: the server then reads them from disk on each request, so a browser refresh shows your edits without a restart. Leave `UI_DIR` unset in production.

With the mock, add a Microsoft destination with *Custom endpoints*, setting both URLs to `http://127.0.0.1:4010`.
Recipients containing `throttle` get a 429, and recipients containing `denied` get a 403.

### Releasing

CI (`.github/workflows/ci.yml`) checks formatting, runs `go vet`, the tests and `govulncheck`, and builds and smoke-tests the image on every push and pull request. It also runs weekly, so newly published Go vulnerabilities show up without new commits.
`.github/workflows/release.yml` publishes the image: every push to `main` updates `:edge`, and a version tag publishes a release:

```bash
git tag v1.0.0
```
```bash
git push origin v1.0.0
```

The first time, make the package public: GitHub › your profile or organization › **Packages** › `alertmux` ›
**Package settings** › **Change visibility** › Public. Images carry SBOM and build-provenance attestations
(`gh attestation verify oci://ghcr.io/makizm/alertmux:0.2.0 --owner makizm`).

Layout: `cmd/alertmux` (main) · `internal/smtpd` (listener) · `internal/relay` (policy, routing, queue) ·
`internal/mime` · `internal/destinations` (Microsoft, Google, Teams, Slack) · `internal/httpapi` (router, auth,
JSON API, SSE) · `internal/store` (SQLite + spool) · `web/public` (UI, embedded) · `cmd/mockupstream`,
`cmd/sendtest` (dev tools).

## License

Copyright 2026 Max Leychenko. Licensed under the [Apache License 2.0](LICENSE).
