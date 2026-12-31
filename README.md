# WAFU Firewall for LaveroAdmin

Web Application Firewall (WAF) management extension for LaveroAdmin.

## Installation

```bash
composer require laveroadmin/wafu
php artisan migrate
php artisan admin:import wafu
```

## Features

- **Security Center (`wafu/center`)**: Site-wide Security Posture Score (0–100), attack vector breakdown, endpoint hotspots, predictive early warnings (recon-to-exploit chains and `/24`/`/64` subnet waves), rule suggestions queue with dry-run previews, opt-in predictive subnet auto-blocking, and a visual rule builder
- **Block Dossier (`wafu/blocks/{id}`)**: Detailed attacker profile for each blocked IP/CIDR with Risk Score (0–100) and contributing factors, User-Agent classification, attack vectors, subnet neighbors, contextual defense recommendations, and chronological events/journal timeline
- **Artisan Analysis Command (`php artisan wafu:analyze --days=7`)**: Offline analysis command suitable for cron or Laravel Scheduler to refresh rule suggestions and inspect posture
- Real-time security event log with threat inspection, including JSON bodies, raw bodies, and upload filenames
- IP blocking and whitelist management (including configurable automatic IP ban after N violations in M minutes)
- Inspection limits and an attacker journal that keeps recording a client after a module matches, either in the admin database or in the Laravel log
- HTTP method allowlist and URI allow/deny modules (including custom deny prefixes managed from the Security Center)
- Signed remote rules: enable the source, choose the merge strategy, and refresh the ruleset from WAF Settings
- Granular WAF firewall configuration
- Asynchronous logging via Laravel queues

## License

The MIT License (MIT).
