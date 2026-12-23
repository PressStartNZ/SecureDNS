# SecureDNS

[![License: PolyForm Noncommercial 1.0.0](https://img.shields.io/badge/License-PolyForm%20Noncommercial%201.0.0-blue.svg)](LICENSE)
[![Multi-Arch](https://img.shields.io/badge/Docker-linux%2Famd64%20%7C%20linux%2Farm64-0db7ed.svg?logo=docker&logoColor=white)](https://github.com/PressStartNZ/SecureDNS/pkgs/container/securedns)
[![Support on Ko-fi](https://img.shields.io/badge/Ko--fi-Support%20Press%20Start-FF5E5B.svg?logo=ko-fi&logoColor=white)](https://ko-fi.com/pressstartnz)

Self-hosted, **stealth**, per-device Private DNS gateway in front of **Pi-hole v6**.

Share your Pi-hole ad-blocking securely with friends and family over **DNS-over-TLS (DoT, port 853)** and **DNS-over-HTTPS (DoH)** — without a battery-draining VPN, without exposing port 53, without leaking your home LAN hostnames/IPs, and without running an open resolver.

> **Free for personal, family, and homelab use.** Commercial use or resale requires a license — see [License](#license).

---

## Features

- **Stealth Port 853 (Zero-Byte Drop):** Peeks the raw TLS `ClientHello` SNI *before* completing TLS. Missing, invalid, apex, pending, paused, or revoked SNI connections are dropped immediately with **0 bytes sent** — no certificate, no banner, no amplification.
- **Auto-Banning & Probe Visibility:** Rate-limits invalid probes (auto-ban after 10/min for 15 minutes), caps concurrent connections (`1024` global / `32` per IP), keeps a probe history with optional Discord auto-ban WHOIS alerts, and offers 1-click **Unban** in the portal.
- **Per-Device Attribution in Pi-hole v6:** Every approved device gets a cryptographic token and a deterministic virtual IP (e.g. `198.18.200.x`), injected via **EDNS0 Client Subnet (ECS)** and synced via the Pi-hole v6 API so every device appears individually in Query Log and Client Management.
- **Local DNS Shield (Pre- & Post-Query):** Blocks single-label names, `.local`/`.lan`/`.home.arpa`/`.internal`, private rDNS, non-`IN` classes, and private/LAN answer IPs (including `HTTPS`/`SVCB` records) while **preserving Pi-hole NULL ad-blocking (`0.0.0.0` / `::`)**. Supports per-device `Off` / `LAN Only` / `Always` modes with optional external split-horizon fallback.
- **Zero-Env UI & Interactive Setup Wizard:** Boot the container with zero required environment variables and configure everything live in the guided **Setup Wizard** or **Admin Portal → Settings** with hot-reload and built-in help guides.
- **Built-in Wildcard ACME TLS:** Integrated DNS-01 certificate issuance & auto-renewal for 9 providers (`cloudflare`, `duckdns`, `porkbun`, `desec`, `namecheap`, `hetzner`, `digitalocean`, `godaddy`, `rfc2136`), or auto-discover certs from Nginx Proxy Manager / custom files.
- **Hardened Auth & Onboarding:** React 19 + Go single binary with Argon2id passwords, AES-256-GCM encrypted secrets & device tokens, mandatory MFA (Passkeys / WebAuthn + TOTP + recovery codes), optional Google OIDC (PKCE S256), and optional Discord Bot with **1-click Approve / Deny** buttons.
- **Signed Apple Profiles:** Generates DoT/DoH `.mobileconfig` profiles for iOS, iPadOS, and macOS with automatic PKCS#7/CMS signing (`auto` / `custom` / `off`).
- **Encrypted Backup & Restore:** Download encrypted `.bak` backups (**Config Only** or **Config & Data**) and restore either live in Settings or on a fresh install inside the Initial Administrator Setup wizard.

---

## Screenshots

![SecureDNS Admin Overview](docs/screenshots/admin-overview.png)
*Admin Overview — Pi-hole v6 EDNS0 ECS health, wildcard TLS certificate status, Discord Bot status, and relay metrics.*

![SecureDNS Stealth & Probes](docs/screenshots/stealth-probes.png)
*Stealth & Probes — Pre-TLS zero-byte drops, auto-banning, LAN filter toggle, and origin lookup for unauthorized probes.*

<table>
  <tr>
    <td width="50%" align="center">
      <img src="docs/screenshots/admin-settings.png" alt="Admin Settings & Live Configuration" /><br />
      <sub><strong>Admin Settings</strong> — Live hot-reloaded configuration with AES-256-GCM encrypted secrets</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/screenshots/setup-wizard.png" alt="Interactive Setup Wizard" /><br />
      <sub><strong>Setup Wizard</strong> — Guided 7-step first-run onboarding</sub>
    </td>
  </tr>
</table>

<p align="center">
  <img src="docs/screenshots/login.png" alt="SecureDNS Login Portal" width="65%" /><br />
  <sub><strong>Login Portal</strong> — Unified Google Sign-In, Passkey/WebAuthn, and password login</sub>
</p>

---

## Architecture

```mermaid
flowchart LR
    Phone["Android / iOS / macOS / Windows\n(DoT :853 or DoH :443)"]
    Proxy["Reverse Proxy\n(:443 HTTPS -> :8080)"]
    SDNS["SecureDNS\n(non-root UID 1000, read-only rootfs)"]
    PH["Pi-hole v6\n(:53 DNS + API)"]
    DISC["Discord Bot / Webhook\n(optional)"]

    Phone -- "DoT :853 (pre-TLS SNI stealth)" --> SDNS
    Phone -- "HTTPS :443 (/dns-query/<token>)" --> Proxy
    Proxy -- "HTTP :8080" --> SDNS
    SDNS -- "UDP/TCP :53 + EDNS0 ECS" --> PH
    SDNS -- "REST API" --> PH
    SDNS -- "Approvals & Ban Alerts" --> DISC
```

---

## Quick Start

Prebuilt multi-arch Docker images are published for **`linux/amd64`** and **`linux/arm64` (Raspberry Pi / ARM servers)**:

```text
ghcr.io/pressstartnz/securedns:latest
```

### Option 1: `docker run` (Zero-Env Startup)

```bash
mkdir -p ./securedns-data
sudo chown -R 1000:1000 ./securedns-data

docker run -d --name securedns \
  --restart unless-stopped \
  -p 853:853 \
  -p 8080:8080 \
  -v "$(pwd)/securedns-data:/data" \
  --add-host=host.docker.internal:host-gateway \
  ghcr.io/pressstartnz/securedns:latest
```

### Option 2: Docker Compose (Recommended)

Use [`docker-compose.securedns.yml`](docker-compose.securedns.yml) as a starting point:

```bash
mkdir -p ./data
sudo chown -R 1000:1000 ./data
docker compose -f docker-compose.securedns.yml up -d
```

- **Settings precedence:** **UI Settings (SQLite `app_settings`) > [Environment Variables](#environment-variables) > Safe Defaults** (see [`.env.example`](.env.example) for the full list).
- **First boot:** If `MASTER_KEY` is unset, a 32-byte key is auto-generated at `/data/master.key` (**back this file up!**). If `TLS_MODE` is unset (or initial ACME/NPM loading fails), SecureDNS falls back to an ephemeral self-signed certificate so the portal always starts cleanly.
- **Health check:** `curl -fsS http://127.0.0.1:8080/healthz`

---

## Environment Variables

SecureDNS boots with **zero required environment variables**. Most runtime settings are managed live inside the **Setup Wizard** or **Admin Portal → Settings** and stored in SQLite (`app_settings`), which always takes precedence over environment variables:

```text
UI Settings (SQLite app_settings)  >  Environment Variables  >  Safe Defaults
```

### Container-Level Variables

These settings control the container process itself and are configured strictly via environment variables (Docker Compose, Portainer, or `docker run -e`):

| Variable | Default | Description |
| --- | --- | --- |
| `MASTER_KEY` | *(auto-generated)* | 32-byte AES-256-GCM encryption key (**64 hex chars** or base64) used to encrypt stored secrets, device tokens, MFA credentials, and `.bak` backups. If unset with `REQUIRE_MASTER_KEY=false`, a key is generated at `<DATA_DIR>/master.key`. |
| `REQUIRE_MASTER_KEY` | `false` | Set to `true` to refuse startup if `MASTER_KEY` is unset (recommended in production when supplying `MASTER_KEY` via environment variable). |
| `TZ` | `UTC` | IANA timezone (e.g. `America/New_York`, `Europe/London`, `Australia/Sydney`). |
| `DATA_DIR` | `/data` | Directory inside the container for the SQLite database, ACME certificates, and auto-generated `master.key`. |
| `HTTP_LISTEN` | `:8080` | Internal listen address for the web portal and DoH endpoint (`/dns-query/<token>`). |
| `DOT_LISTEN` | `:853` | Listen address for the stealth DNS-over-TLS relay. |
| `UPDATE_CHECK_ENABLED` | `true` | Checks GitHub Releases every 6 hours to notify admins in the browser when a newer version is available. Set to `false` to disable outbound release checks. |

### Master Key (`MASTER_KEY` vs `/data/master.key`)

You can manage the encryption Master Key in either of two ways:

1. **Supply `MASTER_KEY` as an environment variable (recommended for production / Portainer / Compose):**
   Generate a random 32-byte key once:
   ```bash
   openssl rand -hex 32
   ```
   Then pass both variables to the container and save the key in your password manager:
   ```yaml
   environment:
     - MASTER_KEY=<64-hex-char-key>
     - REQUIRE_MASTER_KEY=true
   ```
   *(Or with `docker run`: add `-e MASTER_KEY=<64-hex-char-key> -e REQUIRE_MASTER_KEY=true`.)*

2. **Use the auto-generated key file (default zero-env startup):**
   If `MASTER_KEY` is omitted and `REQUIRE_MASTER_KEY=false`, SecureDNS generates a 64-character hex key on first boot and saves it to `<DATA_DIR>/master.key` (permissions `0600`). It is intentionally never displayed in the web UI — **copy its contents into your password manager**, because you will need it to decrypt secrets and restore encrypted `.bak` backups on a new host.

### Optional Runtime Overrides

Every setting available in the Setup Wizard and **Admin Portal → Settings** — including Portal URL, DNS Base Domain, Pi-hole v6 DNS/API/subnet, TLS/ACME & Apple `.mobileconfig` signing, Google OAuth, Discord Bot/Webhook, Local DNS Shield, and blocked probe retention — can also be pre-seeded via environment variables. Changes saved later in the UI take precedence immediately without restarting the container.

See [`.env.example`](.env.example) for the complete commented list of all supported variables and [`docker-compose.securedns.yml`](docker-compose.securedns.yml) for a ready-to-edit Compose stack.

---

## Deployment Guide

### Prerequisites

- Docker Engine + Docker Compose v2 (`amd64` or `arm64`).
- An existing **Pi-hole v6** instance reachable from SecureDNS (DNS port `53` + web API).
- A reverse proxy terminating HTTPS on `:443` for the portal and DoH endpoint (e.g. Nginx Proxy Manager, Caddy, or Traefik).
- A domain you control (e.g. `yourdomain.com`) with DNS API support for a wildcard Let's Encrypt DNS-01 certificate.

---

### Step 1: Enable EDNS0 Client Subnet (ECS) on Pi-hole v6

Add `FTLCONF_dns_EDNS0ECS=true` to your existing `pihole` service so every remote device shows up individually in Pi-hole instead of as a single relay IP:

```yaml
pihole:
  image: pihole/pihole:latest
  container_name: pihole
  network_mode: host
  environment:
    - TZ=UTC
    - FTLCONF_dns_listeningMode=all
    - FTLCONF_webserver_api_app_sudo=true
    - "FTLCONF_webserver_port=8085o,[::]:8085o"
    - FTLCONF_dns_EDNS0ECS=true
  volumes:
    - ./pihole/etc-pihole:/etc/pihole
  restart: unless-stopped
```

Recreate Pi-hole after editing:

```bash
docker compose up -d pihole
```

> **Tip:** Create a dedicated App Password in Pi-hole (**Settings → Web Interface → Expert**) for SecureDNS.

---

### Step 2: Wildcard DNS Records

Devices connect to `<token>.dns.yourdomain.com:853` (DoT) and `https://securedns.yourdomain.com/dns-query/<token>` (DoH). Create:

1. **Wildcard `A` record:** `*.dns.yourdomain.com` → your public IP (or DDNS).
   - **Important (Cloudflare users):** Set `*.dns.yourdomain.com` to **DNS only** (grey cloud), because TCP port `853` must reach your server directly. Keep it as an `A` record (not a `CNAME` to another zone) if using built-in ACME DNS-01.
   - Leave the apex `dns.yourdomain.com` unconfigured for stealth.
2. **Portal record:** `securedns.yourdomain.com` → your reverse proxy's public IP (can be Cloudflare-proxied for HTTPS).

---

### Step 3: Reverse Proxy & Port Forwarding

1. Point your reverse proxy (`securedns.yourdomain.com`, HTTPS `:443`) to `http://<securedns-host>:8080` (enable HSTS & HTTP/2). Do **not** expose port `8080` directly to the internet.
   - `/dns-query` and `/dns-query/<token>` are served on port `8080` automatically.
2. On your router, forward external **TCP port `853`** → `<docker-host-lan-ip>:853`.
   - Do **not** forward UDP/TCP port `53`.

---

### Step 4: Initial Setup Wizard

1. Open `https://securedns.yourdomain.com`.
2. Create the initial administrator account (or restore from an encrypted `.bak` backup).
3. Enroll MFA (**Passkey / WebAuthn** and/or **TOTP Authenticator App**) and save your **10 single-use recovery codes**.
4. Follow the interactive **Setup Wizard** (or visit **Admin Portal → Settings** anytime) to configure:
   - Portal URL & DNS Base Domain
   - Pi-hole v6 DNS address, API URL, App Password & Virtual Device Subnet (default `198.18.200.0/24` to avoid Tailscale `100.64.0.0/10` conflicts)
   - TLS certificates (**Built-in ACME DNS-01**, **Nginx Proxy Manager**, or custom cert files) and Apple `.mobileconfig` signing
   - Optional **Google OAuth 2.0** for friends & family login (redirect URI: `https://securedns.yourdomain.com/api/auth/google/callback`)
   - Optional **Discord Bot** (1-click Approve/Deny + auto-ban WHOIS alerts) or **Webhook** fallback

> **Tip:** If you already run another Discord bot on your host, create a **dedicated Discord Bot application** for SecureDNS to avoid gateway conflicts.

---

### Step 5: Client Setup

Once a device is approved in the portal, copy its **DoT** hostname or **DoH** URL directly from the device card (using the built-in **DoT / DoH** toggle, defaulted by platform) or open its **Setup Guide** modal:

- **Android (9+):** **Settings → Network & internet → Private DNS → Private DNS provider hostname** → `<token>.dns.yourdomain.com`
- **iOS / iPadOS / macOS:** Click **Download .mobileconfig** (DoT or DoH) and install under **VPN & Device Management** (iOS) or **Privacy & Security → Profiles** (macOS).
- **Windows 11:** **Settings → Network & internet → DNS server assignment → Edit (Manual)** → **DNS over HTTPS (manual template)** → `https://securedns.yourdomain.com/dns-query/<token>`
- **Chrome / Edge / Firefox / Brave:** Enable **Secure DNS (DoH)** with `https://securedns.yourdomain.com/dns-query/<token>`.

Pending devices redact their hostname and block `.mobileconfig` downloads until approved so clients cannot connect early and get auto-banned.

---

### Step 6: Verification & Smoke Tests

Run from an external network (e.g. cellular tether):

```bash
# 1. Stealth port 853 drop (invalid SNI must return 0 bytes)
openssl s_client -connect dns.yourdomain.com:853 -servername invalid.dns.yourdomain.com </dev/null

# 2. Valid DoT resolution (requires kdig from knot-dnsutils)
kdig -d @dns.yourdomain.com:853 +tls-host=<token>.dns.yourdomain.com example.com

# 3. Local-DNS blocking (must return NXDOMAIN)
kdig @dns.yourdomain.com:853 +tls-host=<token>.dns.yourdomain.com router.lan

# 4. Ad-blocking preservation (must return 0.0.0.0 or ::)
kdig @dns.yourdomain.com:853 +tls-host=<token>.dns.yourdomain.com doubleclick.net

# 5. Invalid DoH token (must return empty HTTP 404)
curl -i "https://securedns.yourdomain.com/dns-query/notavalidtoken"
```

---

## Troubleshooting

| Symptom | Fix |
| --- | --- |
| `permission denied` reading `/etc/letsencrypt/live/...` | NPM creates cert dirs owned by `root:root`. Grant read ACLs to UID `1000` (`sudo setfacl -R -m u:1000:rX /path/to/npm/letsencrypt/live /path/to/npm/letsencrypt/archive`) or switch to built-in `TLS_MODE=acme`. |
| All clients appear as one IP in Pi-hole | Verify `FTLCONF_dns_EDNS0ECS=true` is set on Pi-hole and Pi-hole was recreated. Click **Sync Now** in Admin Settings. |
| `bind: permission denied` on port `853` | Confirm `cap_add: [NET_BIND_SERVICE]` is present in your Compose file. |
| Cannot write `/data/securedns.db` | Run `sudo chown -R 1000:1000 <your-data-dir>`. |
| Google login returns `redirect_uri_mismatch` | Verify the Google Cloud redirect URI matches `https://<your-portal-host>/api/auth/google/callback` exactly. |
| Android says "Couldn't connect" to Private DNS | Check router port-forward `853/tcp`, confirm `*.dns.yourdomain.com` is **DNS only** (not proxied), ensure the device is **active**, and check certificate expiry in **Admin Portal → Overview**. |
| Legitimate public domain overridden on LAN fails remotely | Set the device's Local DNS mode to **LAN Only** and configure **External Fallback DNS** (e.g. `1.1.1.1:53`) in **Settings → Local DNS Shield**. |

---

## Support the Project

SecureDNS is built and maintained independently by **Press Start**. It is free for personal, family, and homelab use.

If SecureDNS helps keep your devices private and ad-free, you can support ongoing development with a coffee:

[![Support me on Ko-fi](https://ko-fi.com/img/githubbutton_sm.svg)](https://ko-fi.com/pressstartnz)

---

## Security

Please report security vulnerabilities privately — see [`SECURITY.md`](SECURITY.md).

## License

SecureDNS is source-available under the **[PolyForm Noncommercial License 1.0.0](LICENSE)**.

- **Allowed:** Personal, family, educational, research, and homelab self-hosting (free).
- **Not allowed:** Commercial use, resale, paid hosting, or bundling into a commercial product without a separate commercial license from **Press Start**.
