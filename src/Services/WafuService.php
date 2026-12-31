<?php

namespace LaveroAdmin\Admin\Wafu\Services;

use Bespredel\Wafu\Contracts\AuditWriter;
use Bespredel\Wafu\Core\Context;
use Bespredel\Wafu\Core\ContextKeys;
use Bespredel\Wafu\Core\Decision;
use Bespredel\Wafu\Core\Kernel;
use Bespredel\Wafu\Core\Net;
use Bespredel\Wafu\Http\RequestBody;
use Bespredel\Wafu\RemoteRules\FileCache;
use Bespredel\Wafu\RemoteRules\HttpClient;
use Bespredel\Wafu\RemoteRules\RulesManager;
use Illuminate\Http\Request;
use LaveroAdmin\Admin\Wafu\Audit\WafuEventAuditWriter;
use Illuminate\Support\Arr;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;
use LaveroAdmin\Admin\Wafu\Jobs\LogWafuEventJob;
use LaveroAdmin\Admin\Wafu\Models\WafuBlock;
use LaveroAdmin\Admin\Wafu\Models\WafuEvent;
use LaveroAdmin\Admin\Wafu\Models\WafuSetting;
use Symfony\Component\HttpFoundation\IpUtils;

class WafuService
{
    public const TOGGLEABLE_MODULES = [
        'sql_injection',
        'xss',
        'rce',
        'lfi',
        'path_traversal',
        'bad_bots',
        'rate_limit',
        'not_found_abuse',
        'ip_blocklist',
        'method_allowlist',
        'uri_rules',
    ];

    /**
     * Local inspection bounds. A remote ruleset cannot change them.
     * Ceilings match Bespredel\Wafu\Core\InspectionLimits.
     */
    public const INSPECTION_BOUNDS = [
        'max_bytes'        => [1, 16777216],
        'max_items'        => [1, 100000],
        'max_depth'        => [1, 512],
        'pcre_match_limit' => [1, 10000000],
        'pcre_depth_limit' => [1, 100000],
    ];

    public const INSPECTION_DEFAULTS = [
        'max_bytes'        => 1048576,
        'max_items'        => 10000,
        'max_depth'        => 32,
        'pcre_match_limit' => 100000,
        'pcre_depth_limit' => 1000,
    ];

    /**
     * Modules that accept custom raw PCRE patterns stored in WAF settings.
     *
     * @var array<int, string>
     */
    public const PATTERN_MODULES = [
        'sql_injection',
        'xss',
        'rce',
        'lfi',
        'path_traversal',
        'bad_bots',
        'uri_rules',
    ];

    protected static ?string $cachedKernelHash = null;
    protected static ?Kernel $cachedKernel = null;
    protected static ?int $cachedKernelVersion = null;
    protected static ?int $cachedKernelFallbackId = null;
    protected static ?array $cachedRuntimeConfig = null;
    protected static ?int $cachedRuntimeConfigVersion = null;

    /**
     * Per-process table existence lookup cache.
     *
     * @var array<string, bool>
     */
    protected static array $tableExistsCache = [];

    /**
     * Per-process memoized derived settings.
     *
     * @var array<string, mixed>
     */
    protected static array $memo = [];

    protected static ?int $memoVersion = null;

    /**
     * Per-process parsed ruleset cache.
     *
     * @var array<string, mixed>|null
     */
    protected static ?array $loadedRuleset = null;

    protected static ?string $loadedRulesetSignature = null;
    protected const INSPECTION_EXCLUDED_KEYS = [
        'password',
        'password_confirmation',
        'current_password',
        'new_password',
        'old_password',
        'passwd',
        'pwd',
        '_token',
        'csrf_token',
    ];

    protected const LOG_SENSITIVE_KEY_FRAGMENTS = [
        'password',
        'passwd',
        'pwd',
        'secret',
        'token',
        'api_key',
        'apikey',
        'authorization',
        'cookie',
        'cvv',
        'cvc',
        'credit_card',
        'card_number',
        'private_key',
    ];

    public static function isEnabled(): bool
    {
        return static::toBool(WafuSetting::get('enabled', config('wafu.enabled', true)), true);
    }

    public static function getMode(): string
    {
        $mode = (string) WafuSetting::get('mode', config('wafu.mode', 'enforce'));

        return $mode === 'report' ? 'report' : 'enforce';
    }

    public static function isAutoBlockEnabled(): bool
    {
        return static::toBool(WafuSetting::get('auto_block_enabled', config('wafu.auto_block.enabled', true)), true);
    }

    public static function getAutoBlockThreshold(): int
    {
        return max(1, (int) WafuSetting::get('auto_block_threshold', config('wafu.auto_block.threshold', 5)));
    }

    public static function getAutoBlockWindowMinutes(): int
    {
        return max(1, (int) WafuSetting::get('auto_block_window_minutes', config('wafu.auto_block.window_minutes', 10)));
    }

    /**
     * Determine whether opt-in predictive subnet auto-blocking is enabled.
     *
     * @return bool
     */
    public static function isPredictiveAutoBlockEnabled(): bool
    {
        return static::toBool(
            WafuSetting::get('predictive_auto_block_enabled', config('wafu.predictive.auto_block_enabled', false)),
            false
        );
    }

    /**
     * Get custom URI deny prefixes stored in WAF settings.
     *
     * @return array<int, string>
     */
    public static function getCustomUriDenyPrefixes(): array
    {
        return static::memo('custom_uri_deny_prefixes', static function (): array {
            return static::parseLines((string) WafuSetting::get('uri_rules_deny_prefix', ''));
        });
    }

    /**
     * Normalize a URI deny prefix to a leading-slash path.
     *
     * @param string $prefix Raw prefix.
     *
     * @return string Normalized prefix or empty string when invalid.
     */
    public static function normalizeUriPrefix(string $prefix): string
    {
        $prefix = trim($prefix);
        if ($prefix === '' || preg_match('/[\x00-\x1F\x7F]/', $prefix) === 1) {
            return '';
        }

        if (!str_starts_with($prefix, '/')) {
            $prefix = '/' . $prefix;
        }

        return mb_substr($prefix, 0, 255);
    }

    /**
     * Append a URI deny prefix to WAF settings if not already present.
     *
     * @param string $prefix Normalized URI prefix (for example `/.env` or `/wp-login.php`).
     *
     * @return bool
     */
    public static function addCustomUriDenyPrefix(string $prefix): bool
    {
        $prefix = static::normalizeUriPrefix($prefix);
        if ($prefix === '') {
            return false;
        }

        $existing = static::getCustomUriDenyPrefixes();
        if (in_array($prefix, $existing, true)) {
            return false;
        }

        $existing[] = $prefix;
        WafuSetting::set('uri_rules_deny_prefix', implode("\n", $existing));
        static::forgetKernel();

        return true;
    }

    /**
     * Remove a custom URI deny prefix from WAF settings.
     *
     * @param string $prefix URI prefix to remove.
     *
     * @return bool
     */
    public static function removeCustomUriDenyPrefix(string $prefix): bool
    {
        $prefix = static::normalizeUriPrefix($prefix);
        if ($prefix === '') {
            return false;
        }

        $existing = static::getCustomUriDenyPrefixes();
        $filtered = array_values(array_filter($existing, static fn ($item) => $item !== $prefix));
        if (count($filtered) === count($existing)) {
            return false;
        }

        WafuSetting::set('uri_rules_deny_prefix', implode("\n", $filtered));
        static::forgetKernel();

        return true;
    }

    /**
     * Replace an existing custom URI deny prefix.
     *
     * @param string $oldPrefix Previous prefix.
     * @param string $newPrefix New prefix.
     *
     * @return bool
     */
    public static function replaceCustomUriDenyPrefix(string $oldPrefix, string $newPrefix): bool
    {
        $old = static::normalizeUriPrefix($oldPrefix);
        $new = static::normalizeUriPrefix($newPrefix);
        if ($old === '' || $new === '') {
            return false;
        }

        $existing = static::getCustomUriDenyPrefixes();
        $index = array_search($old, $existing, true);
        if ($index === false) {
            return static::addCustomUriDenyPrefix($new);
        }

        if ($old === $new) {
            return true;
        }

        $existing = array_values(array_filter($existing, static fn ($item) => $item !== $old));
        if (!in_array($new, $existing, true)) {
            $existing[] = $new;
        }

        WafuSetting::set('uri_rules_deny_prefix', implode("\n", $existing));
        static::forgetKernel();

        return true;
    }

    /**
     * Get custom PCRE patterns configured for a module.
     *
     * @param string $module WAF module identifier.
     *
     * @return array<int, string>
     */
    public static function getCustomModulePatterns(string $module): array
    {
        $module = trim($module);

        return static::memo('custom_module_patterns:' . $module, static function () use ($module): array {
            return static::parseLines((string) WafuSetting::get("mod_{$module}_custom_patterns", ''));
        });
    }

    /**
     * Validate and normalize a custom raw PCRE pattern for module consumption.
     *
     * The core module registry only treats values starting with `/` or `#` as
     * raw regexes; any other value is treated as a pattern set name.
     *
     * @param string $pattern Raw PCRE pattern.
     *
     * @return string Pattern or empty string when invalid.
     */
    public static function normalizeCustomPattern(string $pattern): string
    {
        $pattern = trim($pattern);
        if ($pattern === '') {
            return '';
        }

        $first = $pattern[0];
        if ($first !== '/' && $first !== '#') {
            return '';
        }

        if (@preg_match($pattern, '') === false) {
            return '';
        }

        return $pattern;
    }

    /**
     * Append a validated PCRE pattern to a module's custom patterns setting.
     *
     * @param string $module  WAF module identifier.
     * @param string $pattern Valid PCRE regex pattern.
     *
     * @return bool
     */
    public static function addCustomModulePattern(string $module, string $pattern): bool
    {
        $module = trim($module);
        $pattern = static::normalizeCustomPattern($pattern);
        if ($module === '' || $pattern === '' || !in_array($module, self::PATTERN_MODULES, true)) {
            return false;
        }

        $existing = static::getCustomModulePatterns($module);
        if (in_array($pattern, $existing, true)) {
            return false;
        }

        $existing[] = $pattern;
        WafuSetting::set("mod_{$module}_custom_patterns", implode("\n", $existing));
        static::forgetKernel();

        return true;
    }

    /**
     * Remove a custom PCRE pattern from a module's settings.
     *
     * @param string $module  WAF module identifier.
     * @param string $pattern Raw pattern to remove.
     *
     * @return bool
     */
    public static function removeCustomModulePattern(string $module, string $pattern): bool
    {
        $module = trim($module);
        $pattern = trim($pattern);
        if ($module === '' || $pattern === '' || !in_array($module, self::PATTERN_MODULES, true)) {
            return false;
        }

        $existing = static::getCustomModulePatterns($module);
        $filtered = array_values(array_filter($existing, static fn ($item) => $item !== $pattern));
        if (count($filtered) === count($existing)) {
            return false;
        }

        WafuSetting::set("mod_{$module}_custom_patterns", implode("\n", $filtered));
        static::forgetKernel();

        return true;
    }

    /**
     * Replace a custom PCRE pattern in a module's settings.
     *
     * @param string $module  WAF module identifier.
     * @param string $old     Previous raw pattern.
     * @param string $new     New raw pattern (must be valid).
     *
     * @return bool
     */
    public static function replaceCustomModulePattern(string $module, string $old, string $new): bool
    {
        $module = trim($module);
        $normalized = static::normalizeCustomPattern($new);
        if ($module === '' || $normalized === '' || !in_array($module, self::PATTERN_MODULES, true)) {
            return false;
        }

        $existing = static::getCustomModulePatterns($module);
        $oldTrimmed = trim($old);
        $index = array_search($oldTrimmed, $existing, true);
        if ($index === false) {
            return static::addCustomModulePattern($module, $normalized);
        }

        if ($oldTrimmed === $normalized) {
            return true;
        }

        $existing = array_values(array_filter($existing, static fn ($item) => $item !== $oldTrimmed));
        if (!in_array($normalized, $existing, true)) {
            $existing[] = $normalized;
        }

        WafuSetting::set("mod_{$module}_custom_patterns", implode("\n", $existing));
        static::forgetKernel();

        return true;
    }

    public static function isModuleEnabled(string $module): bool
    {
        $module = trim($module);
        if (!in_array($module, self::TOGGLEABLE_MODULES, true)) {
            return true;
        }

        return static::toBool(WafuSetting::get("mod_{$module}", true), true);
    }

    public static function getTrustedProxies(): array
    {
        return static::memo('trusted_proxies', static function (): array {
            $default = implode("\n", (array) config('wafu.trusted_proxies', []));

            return static::parseList((string) WafuSetting::get('trusted_proxies', $default));
        });
    }

    public static function getWhitelistedIps(): array
    {
        return static::memo('whitelisted_ips', static function (): array {
            return static::parseList((string) WafuSetting::get('whitelisted_ips', ''));
        });
    }

    public static function isIpWhitelisted(string $ip): bool
    {
        $whitelist = static::getWhitelistedIps();
        if (empty($whitelist) || $ip === '') {
            return false;
        }

        try {
            return IpUtils::checkIp($ip, $whitelist);
        } catch (\Throwable) {
            return in_array($ip, $whitelist, true);
        }
    }

    public static function getExcludedRoutes(): array
    {
        return static::memo('excluded_routes', static function (): array {
            return static::parseList((string) WafuSetting::get('excluded_routes', ''));
        });
    }

    public static function addWhitelistedIp(string $ip): bool
    {
        $ip = trim($ip);
        if ($ip === '') {
            return false;
        }

        $list = static::getWhitelistedIps();
        if (in_array($ip, $list, true)) {
            return false;
        }

        $list[] = $ip;
        WafuSetting::set('whitelisted_ips', implode("\n", $list));

        return true;
    }

    public static function addExcludedRoute(string $route): bool
    {
        $route = trim($route);
        if ($route === '') {
            return false;
        }

        $list = static::getExcludedRoutes();
        if (in_array($route, $list, true)) {
            return false;
        }

        $list[] = $route;
        WafuSetting::set('excluded_routes', implode("\n", $list));

        return true;
    }

    public static function isRouteExcluded(Request $request): bool
    {
        $patterns = static::getExcludedRoutes();
        if (empty($patterns)) {
            return false;
        }

        $path = '/' . ltrim($request->path(), '/');

        foreach ($patterns as $pattern) {
            $trimmed = ltrim($pattern, '/');
            if ($trimmed !== '' && $request->is($trimmed)) {
                return true;
            }
            if (Str::is($pattern, $path)) {
                return true;
            }
        }

        return false;
    }

    public static function parseList(string $raw): array
    {
        $lines = preg_split('/[\r\n,]+/', $raw) ?: [];
        $items = [];

        foreach ($lines as $line) {
            $line = trim($line);
            if ($line !== '') {
                $items[] = $line;
            }
        }

        return array_values(array_unique($items));
    }

    protected static function parseLines(string $raw): array
    {
        $lines = preg_split('/[\r\n]+/', $raw) ?: [];
        $items = [];

        foreach ($lines as $line) {
            $line = trim($line);
            if ($line !== '') {
                $items[] = $line;
            }
        }

        return $items;
    }

    public static function buildRuntimeConfig(?array $baseConfig = null): array
    {
        $useCache = $baseConfig === null;
        $version = WafuSetting::version();
        if ($useCache && static::$cachedRuntimeConfig !== null && static::$cachedRuntimeConfigVersion === $version) {
            return static::$cachedRuntimeConfig;
        }

        $config = $baseConfig ?? (array) config('wafu', []);

        $config['enabled'] = static::isEnabled();
        $config['mode'] = static::getMode();
        $config['trust_forwarded_headers'] = static::toBool(
            WafuSetting::get('trust_forwarded_headers', $config['trust_forwarded_headers'] ?? false)
        );
        $config['trusted_proxies'] = static::getTrustedProxies();

        $pipeline = (array) ($config['pipeline'] ?? []);
        $config['pipeline'] = array_values(array_filter(
            $pipeline,
            static fn ($module) => is_string($module) && static::isModuleEnabled($module)
        ));

        $modules = (array) ($config['modules'] ?? []);

        foreach (['sql_injection', 'xss', 'rce', 'lfi', 'path_traversal', 'bad_bots'] as $mod) {
            if (!isset($modules[$mod]) || !is_array($modules[$mod])) {
                continue;
            }

            $action = WafuSetting::get("mod_{$mod}_action");
            if (is_string($action) && in_array($action, ['block', 'challenge', 'log'], true)) {
                $modules[$mod]['on_match'] = $action;
            }

            if ($mod !== 'bad_bots') {
                $targets = WafuSetting::get("mod_{$mod}_targets");
                if (is_array($targets) && !empty($targets)) {
                    $modules[$mod]['targets'] = array_values(array_intersect(
                        $targets,
                        ['query', 'body', 'cookies', 'uri', 'headers']
                    ));
                }
            }

            $customPatterns = static::parseLines((string) WafuSetting::get("mod_{$mod}_custom_patterns", ''));
            if (!empty($customPatterns)) {
                $existing = (array) ($modules[$mod]['patterns'] ?? []);
                $modules[$mod]['patterns'] = array_values(array_unique(array_merge($existing, $customPatterns)));
            }
        }

        if (isset($modules['rate_limit']) && is_array($modules['rate_limit'])) {
            $limit = (int) WafuSetting::get('rate_limit_limit', $modules['rate_limit']['limit'] ?? 120);
            $interval = (int) WafuSetting::get('rate_limit_interval', $modules['rate_limit']['interval'] ?? 60);
            $keyBy = (string) WafuSetting::get('rate_limit_key_by', $modules['rate_limit']['key_by'] ?? 'ip');
            $action = (string) WafuSetting::get('rate_limit_action', $modules['rate_limit']['on_exceed'] ?? 'challenge');

            $modules['rate_limit']['limit'] = max(1, $limit);
            $modules['rate_limit']['interval'] = max(1, $interval);
            $modules['rate_limit']['key_by'] = in_array($keyBy, ['ip', 'ip+uri'], true) ? $keyBy : 'ip';
            $modules['rate_limit']['on_exceed'] = in_array($action, ['block', 'challenge', 'log'], true) ? $action : 'challenge';
        }

        if (isset($modules['not_found_abuse']) && is_array($modules['not_found_abuse'])) {
            $threshold = (int) WafuSetting::get('not_found_threshold', $modules['not_found_abuse']['threshold'] ?? 20);
            $interval = (int) WafuSetting::get('not_found_interval', $modules['not_found_abuse']['interval'] ?? 300);
            $keyBy = (string) WafuSetting::get('not_found_key_by', $modules['not_found_abuse']['key_by'] ?? 'ip');
            $action = (string) WafuSetting::get('not_found_action', $modules['not_found_abuse']['on_exceed'] ?? 'block');

            $modules['not_found_abuse']['threshold'] = max(1, $threshold);
            $modules['not_found_abuse']['interval'] = max(1, $interval);
            $modules['not_found_abuse']['key_by'] = in_array($keyBy, ['ip', 'ip+uri'], true) ? $keyBy : 'ip';
            $modules['not_found_abuse']['on_exceed'] = in_array($action, ['block', 'challenge', 'log'], true) ? $action : 'block';
        }

        if (isset($modules['uri_rules']) && is_array($modules['uri_rules'])) {
            $customPrefixes = static::getCustomUriDenyPrefixes();
            if (!empty($customPrefixes)) {
                $existingPrefixes = (array) ($modules['uri_rules']['deny_prefix'] ?? []);
                $modules['uri_rules']['deny_prefix'] = array_values(array_unique(array_merge($existingPrefixes, $customPrefixes)));
            }

            $patternSets = (array) ($config['patterns'] ?? []);
            $denyRegex = [];
            foreach ((array) ($modules['uri_rules']['deny_regex'] ?? []) as $item) {
                if (!is_string($item) || $item === '') {
                    continue;
                }
                $first = $item[0];
                if ($first === '/' || $first === '#') {
                    $denyRegex[] = $item;
                    continue;
                }
                foreach ((array) ($patternSets[$item] ?? []) as $setPattern) {
                    if (is_string($setPattern) && $setPattern !== '') {
                        $denyRegex[] = $setPattern;
                    }
                }
            }

            $customUriPatterns = static::getCustomModulePatterns('uri_rules');
            if (!empty($customUriPatterns)) {
                $denyRegex = array_merge($denyRegex, $customUriPatterns);
            }

            $modules['uri_rules']['deny_regex'] = array_values(array_unique($denyRegex));
            unset($modules['uri_rules']['patterns']);
        }

        $config['modules'] = $modules;
        $config['inspection'] = static::getInspectionConfig();
        $config['access_log'] = static::buildAccessLogConfig((array) ($config['access_log'] ?? []));
        $config['remote_rules'] = static::buildRemoteRulesConfig((array) ($config['remote_rules'] ?? []));

        if ($useCache) {
            static::$cachedRuntimeConfig = $config;
            static::$cachedRuntimeConfigVersion = $version;
        }

        return $config;
    }

    public static function isRemoteRulesEnabled(): bool
    {
        return static::toBool(
            WafuSetting::get('remote_rules_enabled', config('wafu.remote_rules.enabled', false)),
            false
        );
    }

    public static function buildRemoteRulesConfig(array $remote): array
    {
        $remote['enabled'] = static::isRemoteRulesEnabled();

        $endpoint = WafuSetting::get('remote_rules_endpoint', null);
        if (is_string($endpoint) && trim($endpoint) !== '') {
            $remote['endpoint'] = trim($endpoint);
        }

        $strategy = (string) WafuSetting::get('remote_rules_merge_strategy', $remote['merge_strategy'] ?? 'remote_wins');
        $remote['merge_strategy'] = $strategy === 'local_wins' ? 'local_wins' : 'remote_wins';
        $remote['use_cache_on_error'] = static::toBool(
            WafuSetting::get('remote_rules_use_cache_on_error', $remote['use_cache_on_error'] ?? true),
            true
        );
        $remote['max_ttl'] = max(0, (int) WafuSetting::get('remote_rules_max_ttl', $remote['max_ttl'] ?? 86400));

        $headers = WafuSetting::get('remote_rules_headers', null);
        if (is_string($headers)) {
            $remote['headers'] = static::parseHeaderLines($headers);
        }

        return $remote;
    }

    public static function isSafeRulesEndpoint(string $endpoint): bool
    {
        $endpoint = trim($endpoint);
        if ($endpoint === '') {
            return true;
        }

        if (class_exists(Net::class)) {
            return Net::isSafeExternalUrl($endpoint);
        }

        if (filter_var($endpoint, FILTER_VALIDATE_URL) === false) {
            return false;
        }

        $parsed = parse_url($endpoint);
        $scheme = strtolower((string) ($parsed['scheme'] ?? ''));
        $host = strtolower((string) ($parsed['host'] ?? ''));
        if (!in_array($scheme, ['http', 'https'], true) || $host === '') {
            return false;
        }

        if ($host === 'localhost' || str_ends_with($host, '.local') || str_ends_with($host, '.internal')) {
            return false;
        }

        $ip = filter_var($host, FILTER_VALIDATE_IP) ? $host : gethostbyname($host);
        if (filter_var($ip, FILTER_VALIDATE_IP)) {
            return filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) !== false;
        }

        return false;
    }

    /**
     * @return array{ok: bool, code: string}
     */
    public static function refreshRemoteRules(): array
    {
        if (!class_exists(RulesManager::class) || !class_exists(HttpClient::class) || !class_exists(FileCache::class)) {
            return ['ok' => false, 'code' => 'remote_rules_unavailable'];
        }

        $remote = static::buildRemoteRulesConfig((array) config('wafu.remote_rules', []));
        if (empty($remote['enabled'])) {
            return ['ok' => false, 'code' => 'remote_rules_disabled'];
        }

        $endpoint = trim((string) ($remote['endpoint'] ?? ''));
        if ($endpoint === '' || !static::isSafeRulesEndpoint($endpoint)) {
            return ['ok' => false, 'code' => 'remote_rules_endpoint_invalid'];
        }

        $cache = static::remoteRulesCache($remote);
        if ($cache === null) {
            return ['ok' => false, 'code' => 'remote_rules_cache_failed'];
        }

        $original = $cache->read();
        if (is_array($original)) {
            $stale = $original;
            $stale['_fetched_at'] = 0;
            try {
                $cache->write($stale);
            } catch (\Throwable) {
                return ['ok' => false, 'code' => 'remote_rules_cache_failed'];
            }
        }

        $started = time();

        try {
            $config = (new RulesManager(new HttpClient(), $cache, $remote))->fetchConfig();
        } catch (\Throwable) {
            $config = null;
        }

        $after = $cache->read();
        $fetchedAt = is_array($after) ? (int) ($after['_fetched_at'] ?? 0) : 0;
        $updated = is_array($config) && $fetchedAt >= $started;

        if (!$updated) {
            if (is_array($original)) {
                try {
                    $cache->write($original);
                } catch (\Throwable) {
                }
            }

            return ['ok' => false, 'code' => 'remote_rules_failed'];
        }

        static::forgetKernel();

        return ['ok' => true, 'code' => 'remote_rules_updated'];
    }

    /**
     * @return array{enabled: bool, endpoint: string, merge_strategy: string, max_ttl: int, use_cache_on_error: bool, headers: string, cached: bool, fetched_at: string, ttl: int, etag: string}
     */
    public static function remoteRulesStatus(): array
    {
        $remote = static::buildRemoteRulesConfig((array) config('wafu.remote_rules', []));
        $cached = static::remoteRulesCache($remote)?->read();
        $fetchedAt = is_array($cached) ? (int) ($cached['_fetched_at'] ?? 0) : 0;

        return [
            'enabled'             => !empty($remote['enabled']),
            'endpoint'            => (string) ($remote['endpoint'] ?? ''),
            'merge_strategy'      => (string) ($remote['merge_strategy'] ?? 'remote_wins'),
            'max_ttl'             => (int) ($remote['max_ttl'] ?? 0),
            'use_cache_on_error'  => !empty($remote['use_cache_on_error']),
            'headers'             => static::formatHeaderLines((array) ($remote['headers'] ?? [])),
            'cached'              => $fetchedAt > 0,
            'fetched_at'          => $fetchedAt > 0 ? date('Y-m-d H:i:s', $fetchedAt) : '',
            'ttl'                 => is_array($cached) ? (int) ($cached['_ttl'] ?? 0) : 0,
            'etag'                => is_array($cached) ? (string) ($cached['_etag'] ?? '') : '',
        ];
    }

    public static function parseHeaderLines(string $raw): array
    {
        $headers = [];
        foreach (preg_split('/\r\n|\r|\n/', $raw) ?: [] as $line) {
            $line = trim($line);
            if ($line === '' || !str_contains($line, ':')) {
                continue;
            }

            [$name, $value] = explode(':', $line, 2);
            $name = trim($name);
            $value = trim($value);
            if ($name === '' || preg_match('/^[A-Za-z0-9-]+$/', $name) !== 1) {
                continue;
            }

            $headers[$name] = $value;
        }

        return $headers;
    }

    public static function formatHeaderLines(array $headers): string
    {
        $lines = [];
        foreach ($headers as $name => $value) {
            if (!is_string($name) || !is_scalar($value)) {
                continue;
            }

            $lines[] = $name . ': ' . $value;
        }

        return implode("\n", $lines);
    }

    protected static function remoteRulesCache(array $remote): ?FileCache
    {
        if (!class_exists(FileCache::class)) {
            return null;
        }

        $dir = (string) ($remote['cache_dir'] ?? (sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'wafu-cache'));
        $file = (string) ($remote['cache_file'] ?? 'ruleset.json');
        if ($dir === '' || $file === '' || str_contains($dir, "\0") || str_contains($file, "\0") || is_link($dir)) {
            return null;
        }

        if (!is_dir($dir) && !@mkdir($dir, 0700, true) && !is_dir($dir)) {
            return null;
        }

        try {
            return new FileCache($dir, $file);
        } catch (\Throwable) {
            return null;
        }
    }

    public static function forgetKernel(): void
    {
        static::$cachedKernel = null;
        static::$cachedKernelHash = null;
        static::$cachedKernelVersion = null;
        static::$cachedKernelFallbackId = null;
        static::$cachedRuntimeConfig = null;
        static::$cachedRuntimeConfigVersion = null;
        static::$memo = [];
        static::$memoVersion = WafuSetting::version();
    }

    /**
     * Memoize a derived value for the current settings revision.
     *
     * @param string   $key     Memo key.
     * @param callable $factory Value resolver.
     *
     * @return mixed
     */
    protected static function memo(string $key, callable $factory): mixed
    {
        $version = WafuSetting::version();
        if (static::$memoVersion !== $version) {
            static::$memoVersion = $version;
            static::$memo = [];
        }

        if (!array_key_exists($key, static::$memo)) {
            static::$memo[$key] = $factory();
        }

        return static::$memo[$key];
    }

    /**
     * Check whether a WAFU table exists, caching the lookup per process.
     *
     * @param string $configKey    Config key under `admin.extensions.wafu`.
     * @param string $defaultTable Default table name.
     *
     * @return bool
     */
    public static function tableExists(string $configKey, string $defaultTable): bool
    {
        $cacheKey = $configKey . '|' . $defaultTable;
        if (array_key_exists($cacheKey, static::$tableExistsCache)) {
            return static::$tableExistsCache[$cacheKey];
        }

        try {
            $connection = config('admin.database.connection') ?: config('database.default');
            $table = (string) config("admin.extensions.wafu.{$configKey}", $defaultTable);

            return static::$tableExistsCache[$cacheKey] = Schema::connection($connection)->hasTable($table);
        } catch (\Throwable) {
            return static::$tableExistsCache[$cacheKey] = false;
        }
    }

    /**
     * Load the packaged WAFU base ruleset (ruleset.json), cached per process.
     *
     * @return array<string, mixed>|null
     */
    public static function loadRuleset(): ?array
    {
        $candidates = [];
        if (function_exists('base_path')) {
            $candidates[] = base_path('vendor/bespredel/wafu/ruleset.json');
        }
        $candidates[] = dirname(__DIR__, 5) . DIRECTORY_SEPARATOR . 'wafu' . DIRECTORY_SEPARATOR . 'ruleset.json';
        $candidates[] = dirname(__DIR__, 5) . DIRECTORY_SEPARATOR . 'packages' . DIRECTORY_SEPARATOR . 'wafu' . DIRECTORY_SEPARATOR . 'ruleset.json';

        foreach ($candidates as $path) {
            if ($path === '' || !is_file($path)) {
                continue;
            }

            $signature = $path . '|' . (int) @filemtime($path) . '|' . (int) @filesize($path);
            if (static::$loadedRuleset !== null && static::$loadedRulesetSignature === $signature) {
                return static::$loadedRuleset;
            }

            $content = @file_get_contents($path);
            if (!is_string($content) || $content === '') {
                continue;
            }

            $decoded = @json_decode($content, true);
            if (is_array($decoded)) {
                static::$loadedRuleset = $decoded;
                static::$loadedRulesetSignature = $signature;

                return $decoded;
            }
        }

        return null;
    }

    /**
     * Read the currently cached remote ruleset snapshot (verified cache payload).
     *
     * @return array{version: string, ttl: int, fetched_at: int, config: array<string, mixed>}|null
     */
    public static function remoteRulesSnapshot(): ?array
    {
        $remote = static::buildRemoteRulesConfig((array) config('wafu.remote_rules', []));
        if (empty($remote['enabled'])) {
            return null;
        }

        $cache = static::remoteRulesCache($remote);
        $cached = $cache?->read();
        if (!is_array($cached) || !is_string($cached['_ruleset_json'] ?? null)) {
            return null;
        }

        $decoded = json_decode($cached['_ruleset_json'], true);
        if (!is_array($decoded) || !is_array($decoded['config'] ?? null)) {
            return null;
        }

        return [
            'version'    => (string) ($decoded['version'] ?? ''),
            'ttl'        => (int) ($decoded['ttl'] ?? 0),
            'fetched_at' => (int) ($cached['_fetched_at'] ?? 0),
            'config'     => $decoded['config'],
        ];
    }

    /**
     * @return array<string, mixed>
     */
    protected static function remoteRulesHash(array $remote): array
    {
        $enabled = !empty($remote['enabled']);
        $dir = (string) ($remote['cache_dir'] ?? (sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'wafu-cache'));
        $file = (string) ($remote['cache_file'] ?? 'ruleset.json');
        $cachePath = rtrim($dir, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR . $file;
        $mtime = ($enabled && is_file($cachePath)) ? (int) @filemtime($cachePath) : 0;
        $size = ($enabled && is_file($cachePath)) ? (int) @filesize($cachePath) : 0;

        $meta = $enabled
            ? Cache::remember('wafu_remote_rules_meta:' . md5($cachePath . '|' . $mtime . '|' . $size), 60, static function () use ($remote) {
                $cached = static::remoteRulesCache($remote)?->read();

                return [
                    'fetched_at' => is_array($cached) ? (int) ($cached['_fetched_at'] ?? 0) : 0,
                    'etag'       => is_array($cached) ? (string) ($cached['_etag'] ?? '') : '',
                ];
            })
            : ['fetched_at' => 0, 'etag' => ''];

        return [
            'enabled'            => $enabled,
            'endpoint'           => (string) ($remote['endpoint'] ?? ''),
            'merge_strategy'     => (string) ($remote['merge_strategy'] ?? ''),
            'max_ttl'            => (int) ($remote['max_ttl'] ?? 0),
            'use_cache_on_error' => !empty($remote['use_cache_on_error']),
            'headers'            => (array) ($remote['headers'] ?? []),
            'cache_fetched_at'   => (int) ($meta['fetched_at'] ?? 0),
            'cache_etag'         => (string) ($meta['etag'] ?? ''),
        ];
    }

    public static function getInspectionConfig(): array
    {
        $base = (array) config('wafu.inspection', []);
        $result = [];

        foreach (self::INSPECTION_BOUNDS as $key => [$min, $max]) {
            $value = WafuSetting::get("inspection_{$key}", $base[$key] ?? self::INSPECTION_DEFAULTS[$key]);
            $result[$key] = max($min, min($max, (int) $value));
        }

        return $result;
    }

    public static function isAccessLogEnabled(): bool
    {
        return static::toBool(
            WafuSetting::get('access_log_enabled', config('wafu.access_log.enabled', false)),
            false
        );
    }

    public static function getAccessLogTrackMinutes(): int
    {
        $defaultSeconds = (int) config('wafu.access_log.track_seconds', 3600);
        $defaultMinutes = max(1, (int) ceil($defaultSeconds / 60));
        $minutes = (int) WafuSetting::get('access_log_track_minutes', $defaultMinutes);

        return max(1, min(10080, $minutes));
    }

    public static function getAccessLogDriver(): string
    {
        $driver = (string) WafuSetting::get('access_log_driver', 'database');

        return $driver === 'laravel' ? 'laravel' : 'database';
    }

    public static function getAccessLogChannel(): string
    {
        $channel = trim((string) WafuSetting::get('access_log_channel', ''));

        return preg_match('/^[A-Za-z0-9._-]{1,64}$/', $channel) === 1 ? $channel : '';
    }

    public static function buildAccessLogConfig(array $access): array
    {
        $access['enabled'] = static::isAccessLogEnabled();
        $access['track_seconds'] = static::getAccessLogTrackMinutes() * 60;

        if (interface_exists(AuditWriter::class)) {
            $access['writer'] = WafuEventAuditWriter::class;
        }

        foreach (['max_file_bytes', 'max_value_bytes'] as $key) {
            if (isset($access[$key])) {
                $access[$key] = (int) $access[$key];
            }
        }

        return $access;
    }

    /**
     * Client IP the same way the firewall resolves it.
     * Only X-Forwarded-For is trusted, and only when the direct peer is a trusted proxy.
     */
    public static function resolveClientIp(array $server, array $headers): string
    {
        $remote = (string) ($server['REMOTE_ADDR'] ?? '');

        if (!class_exists(Context::class)) {
            return $remote;
        }

        try {
            $context = new Context(
                $server,
                [],
                [],
                [],
                $headers,
                static::getTrustedProxies(),
                static::toBool(WafuSetting::get('trust_forwarded_headers', config('wafu.trust_forwarded_headers', false)))
            );
            $ip = $context->getIp();

            return $ip !== '' ? $ip : $remote;
        } catch (\Throwable) {
            return $remote;
        }
    }

    /**
     * Form fields plus JSON, raw bodies, and upload filenames.
     */
    public static function buildInspectedBody(Request $request, ?Kernel $kernel): array
    {
        $fields = $request->request->all();

        if (class_exists(RequestBody::class)) {
            $maxDepth = self::INSPECTION_DEFAULTS['max_depth'];
            if ($kernel !== null && method_exists($kernel, 'getInspectionLimits')) {
                $maxDepth = $kernel->getInspectionLimits()->maxDepth;
            }

            $fields = RequestBody::build(
                $fields,
                $request->getContent(),
                $request->headers->get('Content-Type'),
                RequestBody::collectFileNames($request->files->all()),
                $maxDepth
            );
        }

        return static::stripSensitiveForInspection($fields);
    }

    public static function resolveKernel(?Kernel $fallback = null): ?Kernel
    {
        if (!class_exists(Kernel::class)) {
            return $fallback;
        }

        $version = WafuSetting::version();
        $fallbackId = $fallback !== null ? spl_object_id($fallback) : null;
        if (
            static::$cachedKernel !== null
            && static::$cachedKernelVersion === $version
            && static::$cachedKernelFallbackId === $fallbackId
            && !static::isRemoteRulesEnabled()
        ) {
            return static::$cachedKernel;
        }

        $baseConfig = $fallback !== null ? $fallback->getConfig() : null;
        $runtimeConfig = static::buildRuntimeConfig($baseConfig);
        $hash = md5(json_encode([
            'enabled'                 => $runtimeConfig['enabled'],
            'mode'                    => $runtimeConfig['mode'],
            'trust_forwarded_headers' => $runtimeConfig['trust_forwarded_headers'],
            'trusted_proxies'         => $runtimeConfig['trusted_proxies'],
            'pipeline'                => $runtimeConfig['pipeline'],
            'modules'                 => $runtimeConfig['modules'],
            'inspection'              => $runtimeConfig['inspection'] ?? [],
            'access_log'              => $runtimeConfig['access_log'] ?? [],
            'remote_rules'            => static::remoteRulesHash((array) ($runtimeConfig['remote_rules'] ?? [])),
        ]));

        if (static::$cachedKernel !== null && static::$cachedKernelHash === $hash) {
            static::$cachedKernelVersion = $version;
            static::$cachedKernelFallbackId = $fallbackId;

            return static::$cachedKernel;
        }

        try {
            static::$cachedKernel = new Kernel($runtimeConfig);
            static::$cachedKernelHash = $hash;
            static::$cachedKernelVersion = $version;
            static::$cachedKernelFallbackId = $fallbackId;
        } catch (\Throwable) {
            return $fallback;
        }

        return static::$cachedKernel;
    }

    public static function toBool(mixed $value, bool $default = false): bool
    {
        if (is_bool($value)) {
            return $value;
        }

        if (is_int($value) || is_float($value)) {
            return (bool) $value;
        }

        if (is_string($value)) {
            $trimmed = strtolower(trim($value));
            if ($trimmed === '') {
                return false;
            }

            $parsed = filter_var($trimmed, FILTER_VALIDATE_BOOLEAN, FILTER_NULL_ON_FAILURE);
            return $parsed ?? $default;
        }

        return (bool) $value;
    }

    /**
     * Non-blocking event logging.
     * Dispatches event writing via queue/afterResponse so the HTTP response is never delayed.
     */
    public static function logEvent(
        string  $ip,
        string  $method,
        string  $uri,
        string  $module,
        string  $action,
        ?string $reason = null,
        int     $statusCode = 403,
        ?string $userAgent = null,
        ?array  $payload = null,
        bool    $blocked = true
    ): void
    {
        $data = [
            'ip'          => $ip,
            'method'      => strtoupper($method),
            'uri'         => $uri,
            'module'      => $module,
            'action'      => $action,
            'reason'      => $reason,
            'status_code' => $statusCode,
            'user_agent'  => $userAgent,
            'payload'     => $payload !== null ? static::sanitizePayload($payload) : null,
            'blocked'     => $blocked,
            'created_at'  => now(),
            'updated_at'  => now(),
        ];

        // 1. Dispatch as an afterResponse background task so response returns immediately
        try {
            if (class_exists(LogWafuEventJob::class) && function_exists('dispatch')) {
                LogWafuEventJob::dispatch($data)->afterResponse();
                return;
            }
        }
        catch (\Throwable) {
        }

        // 2. Fallback to PHP shutdown handler (runs after connection closed)
        register_shutdown_function(function () use ($data) {
            try {
                WafuEvent::create($data);
            }
            catch (\Throwable) {
            }
        });
    }

    public static function recordDecision(
        Request  $request,
        Context  $context,
        Decision $decision,
        string   $module = 'firewall'
    ): void
    {
        $ip = $context->getIp() ?: static::resolveClientIp($request->server->all(), $context->getHeaders());
        $report = $context->getAttribute(ContextKeys::REPORT_DECISION);
        $isBlocked = $decision->isBlocked();
        $reason = $decision->getReason();
        $status = $decision->getStatus();
        $meta = $decision->getMeta();

        if (!$isBlocked && is_array($report)) {
            $reason = (string) ($report['reason'] ?? $reason);
            $status = (int) ($report['status'] ?? $status);
            $meta = is_array($report['meta'] ?? null) ? $report['meta'] : $meta;
        }

        $reason = $reason !== '' ? $reason : ($isBlocked ? 'Blocked by WAF' : 'Triggered rule');
        $status = $status > 0 ? $status : 403;
        $match = $context->getAttribute(ContextKeys::MATCH);
        $module = static::moduleNameFromMatch($match, $module);

        $payload = static::sanitizePayload([
            'query'   => Arr::except($request->query->all(), ['_pjax', '_token', '_method']),
            'body'    => static::buildInspectedBody($request, null),
            'headers' => Arr::except($context->getHeaders(), ['cookie', 'authorization']),
            'match'   => $match,
            'meta'    => $meta,
        ]);

        static::logEvent(
            ip: $ip,
            method: $request->method(),
            uri: $request->fullUrl(),
            module: $module,
            action: $isBlocked ? 'block' : 'report',
            reason: $reason,
            statusCode: $status,
            userAgent: $request->userAgent(),
            payload: $payload,
            blocked: $isBlocked
        );

        if ($isBlocked) {
            static::maybeAutoBlock($ip, $module, $reason);
        }
    }

    /**
     * Automatically add an offending IP to WafuBlock after N blocked violations within M minutes.
     */
    public static function maybeAutoBlock(string $ip, string $module, string $reason = ''): void
    {
        $ip = trim($ip);
        if (
            $ip === ''
            || $module === 'ip_blocklist'
            || !static::isAutoBlockEnabled()
            || !static::isModuleEnabled('ip_blocklist')
            || static::getMode() === 'report'
            || static::isIpWhitelisted($ip)
            || WafuBlock::isBlocked($ip)
        ) {
            return;
        }

        $threshold = static::getAutoBlockThreshold();
        $windowMinutes = static::getAutoBlockWindowMinutes();
        $windowSeconds = $windowMinutes * 60;
        $now = time();
        $cutoff = $now - $windowSeconds;
        $cacheKey = 'wafu_autoblock_hits:' . sha1($ip);

        try {
            $hits = Cache::get($cacheKey, []);
            $hits = is_array($hits)
                ? array_values(array_filter($hits, static fn ($ts) => is_int($ts) && $ts >= $cutoff))
                : [];
            $hits[] = $now;

            $count = count($hits);
            if ($count >= $threshold) {
                $shortReason = mb_substr(trim($reason), 0, 140);
                $blockReason = "Auto-blocked: {$count} violations in {$windowMinutes} min ({$module}"
                    . ($shortReason !== '' ? ": {$shortReason}" : '') . ')';
                WafuBlock::block($ip, mb_substr($blockReason, 0, 250));
                Cache::forget($cacheKey);
            } else {
                Cache::put($cacheKey, $hits, $windowSeconds);
            }
        } catch (\Throwable) {
        }
    }

    /**
     * Strip CSRF tokens and explicitly configured ignored fields before WAFU Kernel inspection.
     * Avoids blanket substring exclusions on `password` across all routes so attackers cannot
     * bypass WAF inspection by naming arbitrary parameters `*password*`.
     */
    public static function stripSensitiveForInspection(array $data): array
    {
        $dbIgnored = static::parseList((string) WafuSetting::get('ignored_fields', ''));
        $custom = array_map('strtolower', array_merge((array) config('wafu.ignored_fields', []), $dbIgnored));
        $result = [];

        foreach ($data as $key => $value) {
            $lowerKey = strtolower((string) $key);

            if (
                in_array($lowerKey, self::INSPECTION_EXCLUDED_KEYS, true)
                || in_array($lowerKey, $custom, true)
            ) {
                continue;
            }

            $result[$key] = is_array($value) ? static::stripSensitiveForInspection($value) : $value;
        }

        return $result;
    }

    /**
     * Recursively redact sensitive values (passwords, tokens, secrets) before persisting event logs.
     */
    public static function sanitizePayload(array $payload): array
    {
        $dbSensitive = static::parseList((string) WafuSetting::get('sensitive_fields', ''));
        $custom = array_map('strtolower', array_merge((array) config('wafu.sensitive_fields', []), $dbSensitive));

        if (class_exists(\LaveroAdmin\Admin\Support\SensitiveDataRedactor::class)) {
            return \LaveroAdmin\Admin\Support\SensitiveDataRedactor::redactArray($payload, $custom);
        }

        $result = [];

        foreach ($payload as $key => $value) {
            $lowerKey = strtolower((string) $key);

            if (static::isSensitiveLogKey($lowerKey, $custom)) {
                $result[$key] = '[REDACTED]';
                continue;
            }

            $result[$key] = is_array($value) ? static::sanitizePayload($value) : $value;
        }

        return $result;
    }

    public static function moduleNameFromMatch(mixed $match, string $fallback): string
    {
        if (!is_array($match)) {
            return $fallback;
        }

        $class = $match['module'] ?? '';
        if (!is_string($class) || $class === '') {
            return $fallback;
        }

        if (!str_contains($class, '\\')) {
            return $class;
        }

        $short = substr($class, strrpos($class, '\\') + 1);
        $short = preg_replace('/Module$/', '', $short) ?? $short;

        return Str::snake($short);
    }

    protected static function isSensitiveLogKey(string $lowerKey, array $custom): bool
    {
        if (in_array($lowerKey, $custom, true)) {
            return true;
        }

        foreach (self::LOG_SENSITIVE_KEY_FRAGMENTS as $fragment) {
            if (str_contains($lowerKey, $fragment)) {
                return true;
            }
        }

        return false;
    }
}
