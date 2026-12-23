=== SSLKit – Lightweight HTTPS, SSL Health, Security Headers & Free SSL ===
Contributors: prasadkirpekar
Donate link: https://paypal.me/prasadkirpekar
Tags: ssl, https, free ssl, mixed content, security headers
Requires at least: 5.8
Tested up to: 6.8
Requires PHP: 7.4
Stable tag: 2.1.0
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Zero-bloat SSL health audit, expiry alerts, lockout-proof Force HTTPS, mixed-content fixer, safe security headers & free Let's Encrypt SSL.

== Description ==

**SSLKit** *(formerly WP Free SSL)* is a lightweight, zero-bloat HTTPS and SSL health toolkit for WordPress.

Whether your SSL certificate comes from your web host, Cloudflare, or Let's Encrypt, SSLKit gives you a single calm dashboard to verify that your site is genuinely secure — without turning your admin panel into a bloated security suite.

= Free Features =
* **4-Layer Live SSL Health Audit:** Instantly inspect your SSL certificate (issuer, expiry, TLS version & chain completeness), HTTPS/redirect status (301 vs 302), mixed-content assets, and HTTP security header grade (with duplicate header warnings).
* **Lockout-Proof Force HTTPS & 1-Click Migration:** Runs a live HTTPS pre-flight check before enabling 301 redirects, optionally updates `home` & `siteurl` (with safe rollback), normalizes `$_SERVER['HTTPS']` for Cloudflare Flexible SSL / reverse proxies, and supports a `WPSSL_DISABLE_HTTPS` emergency kill-switch.
* **Managed `.htaccess` Writer & Nginx Snippet:** Optionally writes Apache redirect and header rules inside `# BEGIN SSLKit` markers (with one-time backup and auto-removal) and generates a copyable Nginx configuration snippet.
* **Runtime Mixed-Content Fixer + `upgrade-insecure-requests`:** Safely upgrades insecure `http://` assets at runtime (frontend and optional `wp-admin`) plus zero-risk `Content-Security-Policy: upgrade-insecure-requests`.
* **Basic HSTS Toggle & Preload Checklist:** Sends `Strict-Transport-Security` safely over HTTPS requests with live preload readiness checks.
* **Zero-Dependency Free Let's Encrypt Generator:** Built-in ACME v2 client (HTTP-01, DNS-01 with live propagation check, Staging Test Mode, download-all bundle, and cPanel CLI/API Token install) with protected key storage outside the plugin directory.
* **Quiet WordPress Site Health Check & Expiry Warning:** Zero-upsell Site Health test and conditional admin warning only when your certificate is missing or has 14 days or fewer left.
* **WP-CLI Commands:** `wp sslkit status`, `wp sslkit audit --format=json`, and `wp sslkit revert --revert-urls`.
* **Settings Export / Import:** Clean JSON transfer with automatic secret redaction.

= SSLKit Pro (One-Time Lifetime License — No Subscriptions) =
* **SSL Expiry Alerts:** Email, Slack, Discord, and custom Webhook alerts at 30 / 14 / 7 / 3 days before expiry.
* **Safe HTTP Security Headers & Secure Cookies:** One-click `nosniff`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy` presets (`Standard` / `Strict` / `Minimal`), `Cross-Origin-Opener-Policy` (COOP), `Cross-Origin-Resource-Policy` (CORP), and `Secure` auth cookies.
* **Read-Only Deep Mixed-Content Scanner:** Locate hardcoded internal & external `http://` URLs across published posts, Elementor/page-builder `wp_postmeta`, and theme widgets with direct Edit links — zero risk of corrupting serialized data.
* **Wildcard SSL & cPanel Auto-Renewal:** Issue `*.domain.com` certificates and automate daily expiry checks & cPanel UAPI renewals.
* **Token-Protected JSON Health Endpoint:** Monitor all client sites from Uptime Kuma, n8n, or your agency dashboard.
* **Printable Client SSL Health Reports:** Generate clean, shareable HTTPS health summaries.

Pricing: **$19 (1 site) / $39 (5 sites) / $69 (Unlimited sites)** — pay once, keep forever.

= More Free Zero-Bloat Plugins by the Same Author =

* **[Image Pilot](https://wordpress.org/plugins/imagepilot/) — Safe Media Cleaner & Local Image Optimizer:** Reclaim gigabytes of wasted disk space safely with a 4-layer storage audit, protected Quarantine, 1-click rollback, duplicate detection, and local GD/Imagick optimization.

*Built by Prasad Kirpekar, creator of [WP Meta and Date Remover](https://wordpress.org/plugins/wp-meta-and-date-remover/) — trusted by 80,000+ WordPress sites.*

== Installation ==

1. Upload and activate **SSLKit** via **Plugins → Add New**.
2. Open **SSLKit** in the WordPress admin sidebar.
3. Review your **4-Layer Live SSL Health Audit** on the Overview tab.
4. Enable **Force HTTPS** or generate a free Let's Encrypt certificate if your host does not already provide one.

== Frequently Asked Questions ==

= Do I need to generate a certificate if my host already provides SSL? =
No. SSLKit detects your existing host or Cloudflare SSL automatically and tells you right away so you never overwrite a working certificate.

= What if Force HTTPS causes a redirect loop on my server? =
Add `define('WPSSL_DISABLE_HTTPS', true);` to your `wp-config.php` file to immediately pause HTTPS redirects, or click **Emergency Revert to HTTP** inside **SSLKit → Tools**.

= Where are generated private keys stored? =
Keys are stored inside a protected subdirectory in `wp-content/uploads/` guarded by `.htaccess` deny rules, an `index.php` stub, and `0600` file permissions — never inside the web-accessible plugin folder.

== Screenshots ==

1. Overview — 4-Layer Live SSL Health Audit showing certificate expiry, TLS version, HTTPS redirects, mixed-content status, and security header grade.
2. HTTPS & Headers — Simplified goal-based cards with lockout-proof Force HTTPS, Mixed-Content Fixer, 1-click Security Header presets, and Expiry Alerts.
3. SSL Certificate — Smart host SSL detection plus a zero-dependency 3-step Let's Encrypt ACME v2 certificate generator.
4. Tools — Environment diagnostics, JSON Health Endpoint, printable Client SSL Reports, WP-CLI commands, and Emergency Revert to HTTP.

== Changelog ==

= 2.1.0 =
* Improved admin dashboard navigation and UI polish.
* Updated plugin metadata and general WordPress admin refinements.

= 2.0.0 =
* Rebranded from **WP Free SSL** to **SSLKit** (slug unchanged for seamless updates).
* Complete Vue 3 + Tailwind admin UI with Overview, HTTPS & Headers, SSL Certificate, and Tools tabs.
* Added 4-Layer Live SSL Health Audit with TLS protocol/chain completeness, 301 vs 302 redirect checks, HSTS Preload readiness, and duplicate header detection.
* Added lockout-proof Force HTTPS pre-flight check, opt-in `home`/`siteurl` migration & rollback, early Cloudflare/reverse-proxy `$_SERVER['HTTPS']` normalization, and `WPSSL_DISABLE_HTTPS` kill-switch.
* Added managed Apache `.htaccess` writer (with one-time backup & safe marker cleanup) and copyable Nginx configuration snippet.
* Added zero-risk `Content-Security-Policy: upgrade-insecure-requests`, optional `wp-admin` mixed-content fixer, `Permissions-Policy` presets, `COOP`/`CORP` headers, and `Secure` auth cookies (Pro).
* Added quiet WordPress Site Health check (zero upsells) and WP-CLI commands (`wp sslkit status`, `audit`, `revert`).
* Added daily SSL expiry monitoring with Email, Slack, Discord & custom Webhook alerts (Pro).
* Added read-only Deep Mixed-Content Scanner covering posts, Elementor/page-builder `wp_postmeta`, widgets, and external `http://` URLs (Pro).
* Replaced bloated `lib/vendor/` dependencies and static CA bundle with a clean, zero-dependency ACME v2 client (`SSLKit\Classes\AcmeClient`) featuring Staging Test Mode, live DNS-01 propagation checks, bundle download, and cPanel API Token install fallback.
* Hardened security: protected key storage (`0600`), `0755` challenge dir, escaped cPanel `uapi` shell calls, and nonce/capability guards on all AJAX endpoints.
* Automatic migration of legacy v1.2.8 settings (`wppssl_ssl_activated`, `wpssl_basedomain`, `wpssl_email`).

= 1.2.5 =
* Fixed certificate install issue.
* Improved certificate download tab.

= 1.0.0 =
* Initial release with DNS-based SSL issue.
