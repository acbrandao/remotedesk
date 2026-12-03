# RemoteDesk

A self-hosted, browser-based remote desktop manager for **SSH**, **Windows RDP** and **VNC**.
Sign in, pick a computer, connect, work. No client software, no plugins, and no direct
browser connections to RDP/VNC/SSH ports.

![Go](https://img.shields.io/badge/Go-1.27-00ADD8?logo=go&logoColor=white)
![React](https://img.shields.io/badge/React-18-61DAFB?logo=react&logoColor=black)
![Apache Guacamole](https://img.shields.io/badge/guacd-1.6.0-578B34)
![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?logo=docker&logoColor=white)

![RemoteDesk connections](docs/screenshots/connections.png)

## Features

- **SSH, RDP, VNC and web consoles** in browser tabs: xterm.js for SSH, Apache Guacamole for RDP/VNC,
  and an authenticated HTTP(S) pass-through for router, NAS and hypervisor admin pages
- **One published port**: all traffic goes through the RemoteDesk server; remote hosts are never exposed to the browser
- **Encrypted credential vault** (AES-256-GCM, master key kept outside the database), Argon2id passwords, TOTP two-factor
- **Network discovery** to find SSH/RDP/VNC hosts on allowed ranges
- **Live status, screen previews, favorites, session history and an audit log**
- **Multi-user administration**: roles, per-user session limits, destination allowlist, forced session termination
- **Single Go binary** with the UI embedded and SQLite storage; ships as a two-container Docker Compose stack
- Light and dark themes

## Screenshots

| Dashboard | Light theme |
|---|---|
| ![Dashboard](docs/screenshots/dashboard.png) | ![Dashboard, light theme](docs/screenshots/dashboard-light.png) |
| **New connection** | **Network discovery** |
| ![New connection form](docs/screenshots/new-connection.png) | ![Network scan](docs/screenshots/network-scan.png) |
| **Administration** | **Sign in** |
| ![Administration](docs/screenshots/admin.png) | ![Sign in](docs/screenshots/login.png) |

## Quick start

```bash
cp .env.example .env          # set RD_MASTER_KEY (openssl rand -base64 32) and RD_ADMIN_PASSWORD
docker compose up -d --build  # UI on http://127.0.0.1:8080; put an HTTPS reverse proxy in front
```

- [Architecture](#architecture)
- [Install (Docker Compose)](#install-docker-compose)
- [Reverse proxy](#reverse-proxy)
- [Network requirements](#network-requirements)
- [Configuration](#configuration)
- [Administration](#administration)
- [Backup and restore](#backup-and-restore)
- [Upgrade](#upgrade)
- [Troubleshooting](#troubleshooting)
- [Security model](#security-model)
- [Development](#development)
- [Licenses and attribution](#licenses-and-attribution)

## Architecture

```
 Browser ──HTTPS/WSS (443)──▶ Reverse proxy ──▶ remotedesk (Go) ──▶ guacd ──RDP/VNC──▶ Windows / Linux desktops
   React UI                    Caddy / nginx      │  auth, API,         (Apache Guacamole,
   xterm.js (SSH)                                 │  SQLite, tunnel     internal network only)
   guacamole-common-js (RDP/VNC)                  └──────────SSH (golang.org/x/crypto/ssh)──────▶ Linux / Unix hosts
```

| Component | Technology | Why |
|---|---|---|
| Frontend | React 18 + TypeScript, Vite, Tailwind CSS, Lucide icons | Small bundle (~95 KB gzipped for the app shell; terminal and desktop renderers lazy-load), strong typing, consistent design system |
| Control plane | Go 1.27 single binary (`net/http`, gorilla/websocket) | Low memory, cheap concurrency for many sessions, easy deployment |
| Database | SQLite (embedded, WAL mode, pure-Go driver) | Zero-ops persistence; one file on a volume |
| RDP / VNC | **Apache Guacamole `guacd` 1.5.5** | Mature, proven protocol engine; never reimplemented here |
| Browser display | **guacamole-common-js 1.5.0** (`Guacamole.Client`, `Display`, `Mouse`, `Keyboard`, clipboard streams) | Official client library for guacd's instruction stream |
| SSH | `golang.org/x/crypto/ssh` + **xterm.js** | Proper PTY, resize, keepalives, host-key verification, and the ability to keep a shell alive while the browser reconnects |

### Communication model

1. The browser talks only to its own origin over HTTPS. API calls use a session cookie
   (HTTP-only, `SameSite=Lax`, `Secure` behind HTTPS) plus a CSRF token header.
2. To connect, the browser opens a WebSocket to `/api/tunnel/ws` (or, if a proxy blocks
   WebSockets, the long-polling fallback under `/api/tunnel/http/`). The first message names
   the connection and repeats the CSRF token.
3. The server checks the session, confirms the connection **belongs to the signed-in user**,
   enforces session limits, resolves the hostname, checks it against the administrator's
   **destination allowlist**, and pins the approved IP address. Only then is a gateway
   connection allocated.
4. RDP/VNC: the server opens a TCP connection to guacd, performs the Guacamole handshake
   with the decrypted credentials, and relays whole instructions between guacd and the
   browser. SSH: the server opens the SSH connection itself and relays terminal bytes.
5. guacd is only reachable from the RemoteDesk container on a private Docker network.

Frames on the tunnel: text `#{json}` = control (stages, host-key prompts, errors), other
text = Guacamole instructions, binary = terminal bytes.

### Connection state machine

`idle → validating → authenticating → gateway → host → initializing → connected`,
plus `reconnecting`, `disconnected` and `failed`. The server reports each setup stage and
declares a session connected only once it really exists (first rendered frame from guacd,
or an open SSH shell). The browser:

- retries transport and gateway failures automatically with **exponential backoff and
  jitter** (up to 4 attempts), switching to the HTTP fallback if WebSockets keep failing;
- never retries automatically once credentials may have been sent; wrong passwords,
  host-key problems and policy refusals wait for the user;
- ignores repeated Connect clicks for an attempt already in progress, and lets the user
  cancel at any stage;
- detects dead transports (no frames, not even 15 s keepalives, for 40 s);
- for **SSH**, keeps the shell running on the gateway for a grace period (default 90 s)
  when the browser drops, then **re-attaches the same shell** and replays recent output,
  including after a page reload;
- for **RDP/VNC**, says clearly that the previous session ended and offers to start a new
  one (Windows usually keeps the desktop signed in).

Every failure is classified (host unreachable, connection refused, timeout, login failed,
host-key problem, destination not permitted, gateway unavailable, WebSocket failure, and
others) and shown with an explanation, a suggested action, and an expandable diagnostics
panel with a copy button. Diagnostics never include secrets or session tokens.

## Install (Docker Compose)

Requirements: Docker with Compose v2, a hostname, and an HTTPS reverse proxy.

```bash
git clone <this repository> remotedesk && cd remotedesk
cp .env.example .env
openssl rand -base64 32          # paste into RD_MASTER_KEY
$EDITOR .env                     # set RD_ADMIN_PASSWORD (10+ characters) and RD_PROXY_HOPS
docker compose up -d --build
docker compose ps                # both services should become "healthy"
```

Open the site through your reverse proxy and sign in with the admin account. Then remove
`RD_ADMIN_PASSWORD` from `.env` (it is only used when the database has no users).

**Back up `RD_MASTER_KEY`** in a password manager. It encrypts every stored password and
private key, and it is deliberately not stored in the database or in backups. If it is
lost, users must re-enter their credentials.

Then, in **Administration → Policy**, set the networks and ports users may connect to.
The defaults allow the private ranges (10/8, 172.16/12, 192.168/16) on ports 22, 3389 and
5900-5999.

Without Docker: run `./build.sh`, start `guacd` somewhere private, and run
`bin/remotedesk` with the same environment variables (`RD_GUACD_ADDR`, `RD_DATA_DIR`,
`RD_LISTEN`). The binary contains the whole frontend.

## Reverse proxy

RemoteDesk must sit behind HTTPS. The proxy has to pass WebSocket upgrades, must not
buffer responses, and must allow long-lived connections.

- **Caddy**: see [deploy/Caddyfile](deploy/Caddyfile). WebSockets work without extra settings.
- **nginx**: see [deploy/nginx.conf](deploy/nginx.conf) (`Upgrade`/`Connection` headers,
  `proxy_buffering off`, `proxy_read_timeout 3600s`).

Set `RD_PROXY_HOPS` to the number of proxies in front of RemoteDesk (Caddy → nginx → app
is 2). That number is how the real client address is read from `X-Forwarded-For` for audit
logs and rate limiting. Any value a client adds itself is ignored.

No CORS configuration is needed or wanted: the UI, API and tunnel share one origin.

## Network requirements

For network administrators approving a deployment:

| From | To | Port | Purpose |
|---|---|---|---|
| User browsers | RemoteDesk hostname | TCP 443 (HTTPS + secure WebSocket on the same origin) | Everything the user does |
| RemoteDesk server | Remote computers | TCP 22 (SSH), 3389 (RDP), 5900+ (VNC), or as configured | Outbound sessions, limited by the allowlist |
| RemoteDesk server | Docker image registries | TCP 443 | Only when installing or upgrading |

- Browsers never connect to RDP, VNC or SSH ports, or to guacd (TCP 4822, internal only).
- All JavaScript, CSS, fonts and icons are served by RemoteDesk itself; no CDN is used.
- If a web proxy blocks WebSocket upgrades, RemoteDesk falls back to HTTP long-polling on
  the same origin. That works, but is slower; permitting WebSockets for the RemoteDesk
  hostname is recommended.
- RemoteDesk does not try to bypass firewalls or proxy policy. When a destination is
  blocked, the error says which host and port could not be reached so it can be permitted.

## Configuration

Environment variables (see [.env.example](.env.example)):

| Variable | Default | Meaning |
|---|---|---|
| `RD_WEB_DOMAIN` | (off) | Parent domain for web pass-through addresses, e.g. `web.example.com` (see Web connections) |
| `RD_MASTER_KEY` | (required in Docker) | Base64 32-byte AES-256-GCM key. Alternatively `RD_MASTER_KEY_FILE`; outside Docker a key file is generated in the data directory on first start |
| `RD_ADMIN_USER` / `RD_ADMIN_EMAIL` / `RD_ADMIN_PASSWORD` | | First administrator, created only when no users exist |
| `RD_PROXY_HOPS` | `0` | Trusted reverse proxies in front |
| `RD_ALLOWED_HOSTS` | (any) | Comma-separated hostnames to answer for; other `Host` headers get 421 |
| `RD_PUBLIC_URL` | (from request) | Base URL used in password-reset links |
| `RD_COOKIE_SECURE` | `auto` | `auto` uses HTTPS detection via the proxy; or force `true`/`false` |
| `RD_GUACD_ADDR` | `127.0.0.1:4822` | guacd address (`guacd:4822` in Compose) |
| `RD_DATA_DIR` / `RD_LISTEN` | `./data` / `:8080` | Database location / listen address |
| `RD_SMTP_HOST`, `_PORT`, `_USER`, `_PASS`, `_FROM` | | Enables self-service password reset by email |

Runtime settings are edited in **Administration → Policy** and stored in the database:
self-registration, network scanning on/off, destination allowlist (IPs, CIDR ranges, hostnames, `*.domain`),
permitted ports, connection timeout, idle timeout, SSH reconnect window, and per-user and
server-wide session limits. Per-user limits can be set on each account.

## Web connections (HTTP/HTTPS pass-through)

A **Web** connection opens a device's own web interface (router, NAS, Proxmox,
printer, Home Assistant...) at an address like `https://192.168.1.1` in a new
browser tab, through RemoteDesk, from anywhere RemoteDesk is reachable. Pages,
logins, cookies, file uploads, live updates and WebSocket consoles pass through
unchanged; you sign in on the device's own login page.

### How it works

Each web connection gets a permanent random address of its own:
`<slug>.<RD_WEB_DOMAIN>`, e.g. `k3x9a2b7qd.web.example.com`. A separate address
(browser origin) per device is what makes pass-through safe: the device's
scripts can never read or act on RemoteDesk itself, or on another device.
Serving devices under a path of RemoteDesk's own address would hand any
compromised device (or any file it serves) control of your RemoteDesk session.

1. **Open** on the card asks RemoteDesk for a one-time ticket (60 s). The
   server checks that you own the connection and that the destination and port
   are allowed, and pins the resolved IP address.
2. The new tab POSTs the ticket to the connection's address (never in a URL or
   history). It becomes a session cookie for that address only.
3. Requests on that address are reverse-proxied to the pinned IP.

RemoteDesk's cookies never reach the device. Absolute redirects and
`Domain=` cookies from the device are mapped to the pass-through address.
`Origin`/`Referer` are presented as the device's own so its CSRF checks pass.
Cookies named like RemoteDesk's are refused. Access ends when you sign out of
RemoteDesk, when your account is disabled, or when the connection is edited
or deleted (checked at least every 30 s, immediately on sign-out). It also
ends after the idle timeout, and at most 12 hours after opening. Each open
appears in Recent Sessions and the audit log, and administrators can terminate
it under Administration → Sessions.

### Setup

1. **Pick a parent domain** and set `RD_WEB_DOMAIN`, e.g. `RD_WEB_DOMAIN=web.example.com`.
2. **DNS:** a wildcard record `*.web.example.com` pointing at your public address
   (or `CNAME` to the RemoteDesk hostname).
3. **Reverse proxy:** route `*.web.example.com` to RemoteDesk with WebSockets and
   no buffering, like the main site. nginx: see
   [deploy/web-passthrough.nginx.conf](deploy/web-passthrough.nginx.conf).
4. **TLS** for the wildcard, with Caddy either:
   - a wildcard certificate via DNS challenge (needs Caddy built with your DNS
     provider's module):
     ```
     *.web.example.com {
         tls { dns <provider> {env.DNS_API_TOKEN} }
         reverse_proxy <remotedesk-or-nginx>:80 { flush_interval -1 }
     }
     ```
   - or on-demand certificates, approved by RemoteDesk so only existing web
     connections get one:
     ```
     {
         on_demand_tls {
             ask http://<remotedesk-or-nginx-lan-ip>/__rd/tls-ask
         }
     }
     *.web.example.com {
         tls {
             on_demand
         }
         reverse_proxy <remotedesk-or-nginx>:80 {
             flush_interval -1
         }
     }
     ```
     `/__rd/tls-ask?domain=<host>` answers 200 only for existing web
     connections, so random names cannot use up your Let's Encrypt quota.
     It is answered on any hostname, including the bare LAN IP. On the
     reference host, [deploy/web-passthrough.nginx.conf](deploy/web-passthrough.nginx.conf)
     routes that one path for the IP and leaves everything else to the default site.
5. **Allow the destinations:** Administration → Policy must permit the device
   addresses and their ports (80, 443 and 8443 are in the defaults).

**From inside the LAN**, if your router does not loop public DNS back, resolve the
wildcard locally: a wildcard on the router's DNS (dnsmasq:
`address=/web.example.com/<server-ip>`), or per connection in the hosts file.
Addresses are permanent; **⋯ → Copy pass-through address** on the card.

Over plain HTTP the pass-through works the same; over HTTPS its cookie is
`__Host-` prefixed and RemoteDesk's own sign-in cookie becomes
`__Host-rd_session`, so pass-through hosts cannot plant cookies on it.

**Limits:** apps that hard-code their own absolute LAN address inside page
content (not in redirects or cookies) may break links; most panels use
relative links. Single sign-on flows that redirect to another domain and back
to the device's LAN address will not return to the pass-through address.

## Terminal copy and paste

| Action | Windows / Linux | macOS |
|---|---|---|
| Copy selection | Ctrl+Shift+C, Ctrl+Insert, or **Ctrl+C while text is selected** (without a selection Ctrl+C is still interrupt) | Cmd+C |
| Paste | Ctrl+V, Ctrl+Shift+V or Shift+Insert | Cmd+V |
| Select inside apps that use the mouse (tmux, vim, htop, some TUIs) | hold **Shift** while dragging | hold **Option** while dragging |

Pastes are sent as bracketed pastes, so shells and TUIs such as Claude Code receive
multi-line text as one paste instead of executing it line by line. When an app copies
text itself (OSC 52: Claude Code, tmux `set-clipboard`, vim/neovim), RemoteDesk puts it
on your clipboard directly over HTTPS; over plain HTTP the browser does not allow that
without a key press, so a notice appears and Ctrl+Shift+C (or the toolbar Copy button)
copies it. The remote side can never read your clipboard.

All shortcuts work over plain HTTP. Only the toolbar **Paste** button needs HTTPS to read
the clipboard directly; over HTTP it opens a box you paste into with Ctrl+V.

## Screen previews

Each connection card shows the last screen of that computer, fading into the card.
After a session is confirmed, the browser captures the remote display (RDP/VNC: the
Guacamole display composite; SSH: the lines of the terminal that have text on them,
drawn with their colours) 5 seconds after connecting, every 2 minutes while the tab is
visible, and once more when the session ends. Blank frames and unchanged screens are
skipped; images are shrunk to at most 640×400 WebP (JPEG where the browser cannot encode
WebP) before upload. Cards without a preview get a protocol-tinted placeholder.

A screen can show sensitive information, so previews are:

- encrypted at rest with the master key (AES-256-GCM, bound to the owner and connection);
- served only to the connection's owner (administrators have no access), with
  `Cache-Control: private, no-store`;
- validated by content (WebP/JPEG/PNG only, at most 300 KB) and rate-limited to one
  update per connection every 15 seconds;
- deleted automatically when the connection's protocol, host or port changes, or when
  the connection is deleted;
- removable per card (**⋯ → Remove preview**), and switchable off under **Account
  Settings → Screen previews**, which also deletes every existing preview.

## Network discovery

**My Connections → Scan network** (also a link next to the hostname field in the
connection form) looks for computers to connect to:

- Enter a range: CIDR (`192.168.1.0/24`), start-end (`192.168.1.10-60` or
  `192.168.1.10-192.168.1.60`) or one address; IPv4 only, at most 1,024 addresses (a /22).
  Ranges are suggested from your own address (when it is private) and from your
  existing connections.
- Probes SSH on 22, RDP on 3389 and VNC on 5900-5901, **from the RemoteDesk server**,
  so it shows what sessions can actually reach. Each open port is identified by its
  protocol greeting (SSH banner, RFB version, RDP X.224 reply); ports that are open but do
  not answer as expected are listed as unconfirmed.
- Results stream in as they are found (a /24 takes a few seconds). **Set up** opens the
  new-connection form pre-filled with protocol, address, port and a name from reverse
  DNS; add credentials and choose **Create and connect**. Endpoints you have already
  saved show **Connect** instead.

Safeguards: only addresses and ports inside the administrator's allowed destinations
are probed (everything else is counted as skipped); one scan per user at a time, 12
scans per user per 10 minutes, 4 server-wide; at most 2 minutes per scan; every scan is
audited (`network.scan`, `network.scan_done` with the range and results count).
Administrators can turn scanning off under **Administration → Policy**. Scans may appear
in intrusion-detection logs on the scanned network, as any port check would.

## Administration

- **Users**: create accounts, change roles, enable or disable (disabling signs the user
  out and ends their sessions), unlock after brute-force lockout, reset two-factor, set
  session limits, and issue a **one-time password reset link** (24 h). Administrators
  never see or set users' passwords, stored credentials or private keys.
- **Sessions**: every active session (user, destination, idle time, attached or held),
  with **Terminate**, plus recent history.
- **Health**: gateway reachability and latency, database latency and size, application
  CPU, memory and goroutines, and session metrics: sessions started, established and
  failed, average time to establish, gateway failures, browser transport interruptions,
  reconnect success rate, and failures by cause.
- **Audit**: sign-ins (including failures), account changes, connection changes, session
  start and end with outcome, host-key trust and mismatches, and admin actions, with the
  source IP. Audit records hold no secrets. History older than 180 days is pruned.

Command line (inside the container: `docker compose exec remotedesk /remotedesk ...`):

```
remotedesk user create [-admin] <username> <email>   # password from stdin or RD_PASSWORD
remotedesk user passwd <username>                    # set a password, sign out everywhere
remotedesk backup <file>                             # consistent online snapshot
remotedesk healthcheck
```

## Backup and restore

The only state is the SQLite database on the `remotedesk-data` volume, plus your
`RD_MASTER_KEY`.

```bash
# Online backup (consistent while running), then copy it off the volume
docker compose exec remotedesk /remotedesk backup /data/backup-$(date +%F).db
docker compose cp remotedesk:/data/backup-$(date +%F).db ./
```

Schedule this daily (cron or a systemd timer), keep copies off the host, and remove old
snapshots from the volume. A backup holds encrypted credentials only and is useless
without the master key, so store the key separately.

Restore (the image has no shell, so a throwaway container does the file work):

```bash
docker compose stop remotedesk
docker run --rm -v remotedesk_remotedesk-data:/data -v "$PWD":/backup alpine sh -c \
  'cp /backup/backup-2026-01-01.db /data/remotedesk.db && rm -f /data/remotedesk.db-wal /data/remotedesk.db-shm && chown 65532:65532 /data/remotedesk.db'
docker compose start remotedesk
```

Use the same `RD_MASTER_KEY` that was in use when the backup was taken.

Logs go to the container's stdout as JSON and are rotated by Docker (10 MB × 5 files per
service, configured in `docker-compose.yml`).

## Upgrade

```bash
docker compose exec remotedesk /remotedesk backup /data/pre-upgrade.db
git pull
docker compose up -d --build
```

On the reference host, `deploy/deploy-local.sh` does this with a safety net: it keeps
the running image as `remotedesk:previous`, removes containers left half-created by an
interrupted deploy, waits up to 90 s for the new version to report healthy, and rolls
back automatically if it does not.

Schema changes are applied automatically at start. Active sessions end during the restart;
SSH users see a clear "session ended" message and can reconnect with one click.

## Troubleshooting

| Symptom | What to check |
|---|---|
| "Secure session could not be established" | The proxy is not passing WebSocket upgrades to `/api/tunnel/ws`. Fix the proxy (see above). The HTTP fallback keeps things working meanwhile; the status pill then shows "(HTTP)" |
| "Gateway unavailable" | `docker compose ps`: is `guacd` healthy? Health page → Gateway |
| "Destination not permitted" | Add the host or network and port in Administration → Policy |
| "Remote computer unreachable" / "Connection timed out" | Route and firewall from the **server** (not your PC) to the computer: `docker compose exec guacd nc -zv <host> <port>` |
| "Connection refused" | The service is not listening on that port (VNC display `:1` is port 5901) |
| RDP: "Session could not be negotiated" | Try Security mode = NLA or TLS; confirm the account may log in remotely |
| VNC: login fails immediately | Wrong VNC password; most VNC servers use only the first 8 characters |
| SSH: host identity warning | The server's key changed. Confirm with the owner, then remove the old key in Account Settings → Trusted SSH hosts |
| Sign-in "temporarily locked" | Wait (lockout grows from 30 s up to 32 min), or unlock the user in Administration |
| Terminal paste button opens a box instead of pasting | The page is served over plain HTTP, where browsers block clipboard reads. Use Ctrl+V in the terminal, or serve RemoteDesk over HTTPS |
| Clipboard does not sync automatically | Browsers allow clipboard access only after permission or a user gesture; use the clipboard panel in the toolbar |

Each failed connection has **Connection details → Copy diagnostics**. Include that text
when asking for help; it contains no passwords or tokens.

## Security model

- **Passwords**: Argon2id (64 MiB, t=3, p=2) with bounded concurrency; constant-time
  verification; a dummy hash for unknown accounts to prevent account discovery by timing.
- **Brute force**: per-IP rate limit on every authentication endpoint (10/min) and
  per-account exponential lockout after 5 failures.
- **Sessions**: 256-bit random tokens; only their SHA-256 is stored; HTTP-only,
  `SameSite=Lax`, `Secure` cookies; sliding 12 h expiry; password changes and resets
  revoke other sessions. Optional TOTP two-factor authentication.
- **CSRF**: per-session token required on every state-changing request and inside the
  tunnel's first message, plus an Origin check (cross-origin WebSocket upgrades rejected).
- **Credentials at rest**: AES-256-GCM with per-value random nonces and owner-bound
  additional data (a ciphertext copied to another user's row fails to decrypt). The key
  lives only in the environment. Credentials are write-only in the API, never logged, and
  never sent to the browser. The only exception is a password the user types into an
  "ask every time" prompt, used once and not stored.
- **Isolation**: every connection query is scoped to the owner in the data layer;
  another user's connection is indistinguishable from a nonexistent one (404).
- **Web pass-through**: every web connection runs on its own hostname (browser
  origin), unreachable without a short-lived ticket from the owner's RemoteDesk
  session; RemoteDesk's cookies are never forwarded; new tabs are opened without a
  link back to RemoteDesk (no reverse tabnabbing).
- **No open proxy**: destination allowlist and port list, checked server-side after DNS
  resolution; the approved IP is pinned so DNS cannot change between check and connect;
  loopback and link-local addresses need an explicit IP rule; guacd is not published.
- **SSH host keys**: never trusted silently. First use asks the user to verify the
  fingerprint; changed keys are blocked with a prominent warning and audited.
- **Browser hardening**: strict Content-Security-Policy (`script-src 'self'`, no inline
  scripts, connections limited to the same origin), `frame-ancestors 'none'`, HSTS behind
  HTTPS, `nosniff`, `Referrer-Policy: no-referrer`. Reset tokens travel in the URL fragment,
  so they never reach server or proxy logs. Browser storage holds only UI preferences and
  open-tab ids.
- **Containers**: non-root distroless image, read-only root filesystem, all capabilities
  dropped, `no-new-privileges`.
- **Dependencies**: `cd web && npm audit --omit=dev`; `cd server && go run golang.org/x/vuln/cmd/govulncheck@latest ./...`.

## Development

```bash
docker run -d -p 127.0.0.1:4822:4822 guacamole/guacd:1.6.0
cd server && RD_DATA_DIR=./data RD_ADMIN_USER=admin RD_ADMIN_PASSWORD=change-me-please go run .
cd web && npm install && npm run dev      # http://localhost:5173, proxies /api to :8080
./build.sh                                # production binary with the embedded UI
```

Layout:

```
server/
  main.go                  entry point, CLI (user create/passwd, backup, healthcheck)
  internal/config          environment configuration, master key loading
  internal/security        Argon2id, AES-256-GCM sealing, TOTP, tokens
  internal/store           SQLite schema and owner-scoped queries
  internal/netpolicy       admin settings, destination allowlist, dial classification
  internal/gateway         session manager, guacd protocol relay, SSH driver, probes
  internal/scan            network discovery jobs (policy-bounded)
  internal/api             HTTP API, auth middleware, tunnel endpoints, static assets
  internal/webui           embedded frontend build
web/src/
  lib/                     API client, router, theme, error catalog
  components/              design-system primitives, shell, connection form
  pages/                   dashboard, connections, sessions, activity, account, admin
  workspace/               transport, state machine, tabs, terminal and desktop views
deploy/                    reverse-proxy examples and this host's deploy script
```

Adding a protocol: add it to the `protocol` CHECK constraint and `optionSpec`, map its
options in `guacParams` (or write a driver like `sshsession.go`), and add a form section
and icon in the frontend. The tunnel, state machine and diagnostics are protocol-agnostic.

## Licenses and attribution

RemoteDesk reuses, unmodified:

| Component | License | Use |
|---|---|---|
| Apache Guacamole `guacd` (Docker image `guacamole/guacd`) | Apache License 2.0 | RDP/VNC protocol execution, run as a separate service |
| guacamole-common-js 1.5.0 (npm packaging of Apache Guacamole's JavaScript client) | Apache License 2.0 | Remote display, input and clipboard in the browser |
| xterm.js (`@xterm/xterm`, `@xterm/addon-fit`) | MIT | Terminal rendering |
| golang.org/x/crypto (ssh, argon2) | BSD-3-Clause | SSH client, password hashing |
| gorilla/websocket | BSD-2-Clause | WebSocket server |
| modernc.org/sqlite | BSD-3-Clause | Embedded SQLite |
| React, Vite, Tailwind CSS, Lucide | MIT / ISC | Frontend |
| Inter, JetBrains Mono (via Fontsource) | SIL Open Font License 1.1 | Self-hosted fonts |
| qrcode-generator | MIT | Two-factor setup QR code |

Apache Guacamole is a trademark of the Apache Software Foundation. RemoteDesk is an
independent project and is not endorsed by the ASF. When redistributing, include the
Apache 2.0 license text and the Guacamole NOTICE file for the Guacamole components.
