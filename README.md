# WAFU Firewall for LaveroAdmin

Web Application Firewall (WAF) management extension for LaveroAdmin.

## Requirements

- PHP >= 8.1
- Laravel: ^10.0 | ^11.0 | ^12.0 | ^13.0
- `laveroadmin/laveroadmin`: `^1.0`
- `bespredel/wafu`
- PHP extensions: `mbstring`, `openssl`, `curl`

## Installation

```bash
composer require laveroadmin/wafu
php artisan migrate
php artisan admin:import wafu
```

## Features

- **Security Center (`wafu/center`)**: Organized into four `.la-subnav` workspaces (`Overview`, `Suggestions`, `Rules`, `Remote Rules`) with a site-wide Security Posture Score (0–100), pass/fail checks, attack activity timeline, vector breakdown, endpoint hotspots, predictive early warnings (recon-to-exploit chains, `/24`/`/64` subnet waves, and 5-minute burst attacks), emerging URI probe detection, stale-suggestion auto-resolution, rule suggestions queue with severity filter, bulk apply for high-confidence safe items, dry-run previews, editable values, and status transitions, opt-in predictive subnet auto-blocking, a visual rule builder with live PCRE preview, and full rule management including built-in signature/prefix overrides (disable, edit, restore, reset) and module filtering
- **Block Dossier (`wafu/blocks/{id}`)**: Forensic attacker profile for each blocked IP/CIDR featuring an attack archetype verdict, exact event/journal counts, post-block persistence tracking, peak 5-minute burst, active span, network scope & CIDR capacity, overlapping block-rule links, inline reason editor, Risk Score (0–100) with gauge and factors, activity timeline, top triggered reasons, localized attack vectors, User-Agent classification with 1-click product-token blocking (including unknown scrapers), top targeted URIs with quick prefix deny, subnet neighbors linked directly to their dossiers, IOC Markdown copy / JSON export, contextual defense recommendations, and a filterable 3-tab timeline (`Events`, `Journal`, `Evidence & Payloads`)
- **Artisan Analysis & Retention Command (`php artisan wafu:analyze --days=7 --prune-days=90`)**: Offline analysis command suitable for cron or Laravel Scheduler to refresh rule suggestions, inspect posture, and optionally prune old events and journal rows in safe 1,000-row batches
- Hot-path performance: memoized ignored/sensitive field maps, zero-allocation fast paths for empty bodies and non-proxy client IPs, skipped cold-start config hashing, short-TTL in-process `WafuBlock` lookup caching, shared posture cache versioning, and lean column projections without `longText` payload scans
- Real-time security event log with threat inspection, including JSON bodies, raw bodies, and upload filenames
- IP blocking and whitelist management (including configurable automatic IP ban after N violations in M minutes)
- Inspection limits and an attacker journal that keeps recording a client after a module matches, either in the admin database or in the Laravel log
- HTTP method allowlist and URI allow/deny modules (including custom deny prefixes managed from the Security Center)
- Signed remote rules: enable the source, choose the merge strategy, refresh the ruleset from WAF Settings or the Security Center, and preview cached remote modules and signature sets
- Per-request performance: settings, derived rule lists, runtime config, resolved kernel, table lookups, and blocked-IP lookups are cached per process and invalidated by a settings revision counter, so rules and settings are not reloaded from the database on every request
- Granular WAF firewall configuration
- Asynchronous logging via Laravel queues

## Publishing

Publish extension resources safely for customization:

```bash
php artisan admin:publish wafu
php artisan vendor:publish --tag=lavero-admin-wafu-views
php artisan vendor:publish --tag=lavero-admin-wafu-lang
php artisan vendor:publish --tag=lavero-admin-wafu-migrations
```

## License

The MIT License (MIT).
