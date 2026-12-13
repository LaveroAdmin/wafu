# WAFU Firewall for LaveroAdmin

Web Application Firewall (WAF) management extension for LaveroAdmin.

## Installation

```bash
composer require laveroadmin/wafu
php artisan migrate
php artisan admin:import wafu
```

## Features

- Real-time security event log with threat inspection, including JSON bodies, raw bodies, and upload filenames
- IP blocking and whitelist management (including configurable automatic IP ban after N violations in M minutes)
- Inspection limits and an attacker journal that keeps recording a client after a module matches, either in the admin database or in the Laravel log
- HTTP method allowlist and URI allow/deny modules
- Signed remote rules: enable the source, choose the merge strategy, and refresh the ruleset from WAF Settings
- Granular WAF firewall configuration
- Asynchronous logging via Laravel queues

## License

The MIT License (MIT).
