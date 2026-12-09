# Hosting

The relay is one long-running container that needs:

1. **Inbound raw TCP** on port 25 (or a custom port) from your devices or networks.
2. **A persistent volume** at `/data` (SQLite database, message spool, generated `secret.key`).
3. **Outbound HTTPS** to Microsoft login/Graph and to Teams Workflows / Slack (`hooks.slack.com`, `slack.com`, `slack-gov.com`) if used, and outbound TCP **587** to Google if used.
   Port 25 outbound is never used, so cloud blocks on outbound 25 don't matter.
4. The admin UI on HTTP 8080, ideally behind HTTPS and not exposed to the internet.

Function-style serverless (AWS Lambda, Google Cloud Run, Azure Functions, Cloudflare Workers) cannot
listen on TCP 25 and isn't supported.

| Platform | TCP 25 ingress | Persistent `/data` | Notes |
|---|---|---|---|
| Docker / VM (self-hosted) | yes | volume | `docker compose up -d` |
| AWS ECS on Fargate | yes, via a **Network Load Balancer** TCP listener | EFS | Enable NLB *proxy protocol v2* and turn on “Expect PROXY protocol header” in Settings to see real client IPs. |
| Azure Container Apps | yes, **TCP ingress** (needs a VNet-integrated environment) | Azure Files | Set `exposedPort: 25`, `targetPort: 25`. Keep `minReplicas: 1`. |
| GCP | Compute Engine VM running Docker | Persistent Disk | Cloud Run can't accept raw TCP. |
| Cloudflare Containers | no: public inbound TCP needs Spectrum (Enterprise) | ephemeral disk | Not supported. |

## Single replica

Run **one** replica. The queue lives in SQLite on the volume, and two replicas sharing one database
over a network filesystem can corrupt it. For high availability, use a fast restart policy. Devices
retry SMTP on 4xx and connection errors, so a short outage only delays mail.

## Securing it

- Keep the SMTP allowlist (Settings) as tight as possible, plus network firewall rules or security groups.
  An empty allowlist without SMTP AUTH is an open relay.
- Inbound SMTP is plain text for now (no STARTTLS/SMTPS). Use it on trusted networks, a VPN or private link,
  or a TLS-terminating TCP proxy until TLS support lands.
- Put the admin UI behind HTTPS (reverse proxy, ALB, Container Apps HTTP ingress) and set `TRUST_PROXY=true`.
  On a Docker host, the [Traefik overlay](#https-with-traefik) does this for you.
  Don't publish 8080 to the internet.
- Set `SECRET_KEY` explicitly, from a file or secret store (`.env`, `--env-file`, a task definition
  secret) rather than generating it on the command line, and back it up together with `/data`.
  Every new container, including after an upgrade, must get the same key, or stored credentials can't be decrypted.

## HTTPS with Traefik

On a Docker host, `docker-compose.traefik.yml` adds [Traefik](https://traefik.io/traefik/) in front of the
admin UI. Traefik serves it over HTTPS only, on `HTTPS_PORT` (default 443), and adds HSTS and other
security headers. There is no plain HTTP listener or redirect on port 80, so the admin UI is never offered
over HTTP. Type the `https://` address. With the overlay, port 8080 is no longer published on the host,
and the relay is run with `TRUST_PROXY=true` and `COOKIE_SECURE=always`. SMTP on `SMTP_PORT` still goes
straight to the relay.

The certificate comes from one of two places:

- **Let's Encrypt** (the default). Traefik gets a certificate and renews it. This needs a DNS name that
  resolves to the host, and port 443 open to the internet so Let's Encrypt can check that you control
  the name (TLS-ALPN challenge). Let's Encrypt always connects to port 443, so with another `HTTPS_PORT`,
  forward 443 to it on your firewall or use your own certificate.
- **Your own certificate files**, signed by a public CA, by your internal CA, or self-signed. Use this
  on a private network, or when your organization issues certificates. Nothing needs to reach the host
  from the internet.

If your own certificate covers `ADMIN_DOMAIN`, Traefik uses it and doesn't ask Let's Encrypt.

Download the overlay next to `docker-compose.yml`:

```bash
curl -fsSLO https://raw.githubusercontent.com/makizm/alertmux/main/docker-compose.traefik.yml
```

Set these in `.env`. The `COMPOSE_FILE` line makes plain `docker compose` commands use both files:

```
COMPOSE_FILE=docker-compose.yml:docker-compose.traefik.yml
ADMIN_DOMAIN=alertmux.example.com
```

### With Let's Encrypt

Optionally set `ACME_EMAIL` in `.env` as the contact address for your Let's Encrypt account. Then start
it, and open `https://alertmux.example.com`:

```bash
docker compose up -d
```

The first certificate can take up to a minute. Until then Traefik serves a self-signed one.
`docker compose logs traefik` shows ACME errors, such as DNS that doesn't point at the host yet or a
blocked port 443. While you test, set
`ACME_CA_SERVER=https://acme-staging-v02.api.letsencrypt.org/directory` to avoid Let's Encrypt's rate
limits. Its certificates aren't trusted by browsers, so remove the setting and delete the `traefik-acme`
volume when you are done.

Certificates use an ECDSA P-256 key. They and the Let's Encrypt account key are stored in the
`traefik-acme` volume.

### With your own certificate

Put three files in a `certs` folder next to `docker-compose.yml`. Set `TLS_CERTS_DIR` in `.env` to use
another folder.

- `cert.pem`: the server certificate for `ADMIN_DOMAIN`, followed by any intermediate CA certificates.
- `key.pem`: its private key, unencrypted.
- `tls.yml`: tells Traefik about the two files. Download the example:

```bash
curl -fsSL https://raw.githubusercontent.com/makizm/alertmux/main/certs/tls.yml.example -o certs/tls.yml
```

To make a self-signed certificate valid for two years instead, with an ECDSA P-256 key:

```bash
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 730 -subj "/CN=alertmux.example.com" -addext "subjectAltName=DNS:alertmux.example.com" -keyout certs/key.pem -out certs/cert.pem
```

P-256 is as strong as RSA-3072, with smaller keys and faster handshakes, and every browser supports it.
Connections are already protected against "harvest now, decrypt later" attacks by quantum computers:
Traefik negotiates the hybrid post-quantum key exchange X25519MLKEM768 with clients that support it, such
as current Chrome, Firefox, Edge and Safari. Post-quantum certificates (ML-DSA) can't be used yet,
because neither Traefik nor browsers accept them.

Browsers warn about a self-signed certificate until you trust it on each computer that opens the admin UI.
A certificate from your internal CA avoids that on computers that already trust the CA.

Add this line to `.env` so Traefik never asks Let's Encrypt, then start it:

```
TLS_CERTRESOLVER=
```

```bash
docker compose up -d
```

To renew, replace `cert.pem` and `key.pem`. Traefik picks up the new files without a restart. It also
watches `tls.yml`, so you can list more certificates there.

Keep `key.pem` readable only by the account that runs Docker. The folder is mounted read-only into
Traefik and kept out of the image build. Traefik reads the Docker socket (read-only) to find the relay,
and only exposes containers labelled `traefik.enable=true`.

## Backups

The image is a single static binary with no shell or `sqlite3`, so take backups from outside the container.
Stop the relay, archive the volume with a throwaway container, then start it again:

```bash
docker stop alertmux
```
```bash
docker run --rm -v alertmux-data:/data:ro -v "$PWD":/backup busybox tar czf /backup/alertmux-data.tgz -C /data .
```
```bash
docker start alertmux
```

With Compose, use `docker compose stop` / `start`, and the volume is named `<project>_relay-data`
(`docker volume ls` shows it). Devices retry while the relay is stopped, so mail is only delayed.

The archive holds `relay.db` (settings, credentials, message log), `secret.key` (if you didn't set
`SECRET_KEY`) and `spool/` (queued message bodies). Keep it as safe as the key: together they decrypt the
stored credentials.
