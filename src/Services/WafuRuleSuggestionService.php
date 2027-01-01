<?php

namespace LaveroAdmin\Admin\Wafu\Services;

use LaveroAdmin\Admin\Wafu\Models\WafuBlock;
use LaveroAdmin\Admin\Wafu\Models\WafuEvent;
use LaveroAdmin\Admin\Wafu\Models\WafuRuleSuggestion;
use LaveroAdmin\Admin\Wafu\Models\WafuSetting;

/**
 * Deterministic rule suggestion, dry-run preview, and safe rule builder service.
 */
class WafuRuleSuggestionService
{
    /**
     * Common high-risk probe URI prefixes detected across real-world web attacks.
     *
     * @var array<int, string>
     */
    protected const KNOWN_PROBE_PREFIXES = [
        '/.env',
        '/.git',
        '/.svn',
        '/.hg',
        '/.htaccess',
        '/.htpasswd',
        '/wp-login.php',
        '/wp-admin',
        '/wp-config.php',
        '/xmlrpc.php',
        '/phpmyadmin',
        '/pma',
        '/adminer',
        '/actuator',
        '/server-status',
        '/vendor/phpunit',
        '/cgi-bin/',
        '/backup.sql',
        '/dump.sql',
        '/config.php.bak',
    ];

    /**
     * Modules that accept custom PCRE patterns via WAF settings.
     *
     * @var array<int, string>
     */
    public const PATTERN_MODULES = WafuService::PATTERN_MODULES;

    /**
     * Analyze recent WAF telemetry and upsert actionable rule suggestions.
     *
     * @param int $days Lookback window in days.
     *
     * @return array{created: int, updated: int, auto_blocked_subnets: int, total_pending: int}
     */
    public static function analyze(int $days = 7): array
    {
        $days = max(1, min(90, $days));
        $created = 0;
        $updated = 0;
        $autoBlockedSubnets = 0;

        if (!static::tableExists('wafu_rule_suggestions')) {
            return [
                'created'              => 0,
                'updated'              => 0,
                'auto_blocked_subnets' => 0,
                'total_pending'        => 0,
            ];
        }

        $candidates = [];

        // 0. Auto-resolve pending suggestions that are already satisfied or whitelisted.
        static::resolveStalePendingSuggestions();

        // 1. Module & posture hardening suggestions.
        foreach (static::detectHardeningCandidates() as $candidate) {
            $candidates[] = $candidate;
        }

        // 2. Event-based suggestions (URI probes, bad bot UAs, repeat offenders, subnet waves, threshold tuning).
        if (static::tableExists('wafu_events')) {
            $events = WafuEvent::query()
                ->select(['id', 'ip', 'uri', 'module', 'blocked', 'user_agent', 'created_at'])
                ->where('created_at', '>=', now()->subDays($days))
                ->orderBy('id', 'desc')
                ->limit(4000)
                ->get();

            $candidates = array_merge(
                $candidates,
                static::detectUriProbeCandidates($events),
                static::detectBadBotUaCandidates($events),
                static::detectRepeatOffenderCandidates($events),
                static::detectSubnetWaveCandidates($events, $autoBlockedSubnets),
                static::detectThresholdTuningCandidates($events),
                static::detectFalsePositiveCandidates($events)
            );
        }

        foreach ($candidates as $item) {
            $result = static::upsertSuggestion($item);
            if ($result === 'created') {
                $created++;
            } elseif ($result === 'updated') {
                $updated++;
            }
        }

        WafuService::forgetPostureCache();

        $totalPending = WafuRuleSuggestion::query()
            ->where('status', WafuRuleSuggestion::STATUS_PENDING)
            ->count();

        return [
            'created'              => $created,
            'updated'              => $updated,
            'auto_blocked_subnets' => $autoBlockedSubnets,
            'total_pending'        => $totalPending,
        ];
    }

    /**
     * Auto-resolve pending suggestions that are already enforced or no longer applicable.
     *
     * @return int Number of resolved suggestions.
     */
    protected static function resolveStalePendingSuggestions(): int
    {
        $resolved = 0;
        $customPrefixes = WafuService::getCustomUriDenyPrefixes();

        $pending = WafuRuleSuggestion::query()
            ->where('status', WafuRuleSuggestion::STATUS_PENDING)
            ->get();

        foreach ($pending as $suggestion) {
            $value = trim((string) $suggestion->rule_value);
            $module = (string) ($suggestion->module ?? '');
            $markApplied = false;
            $markDismissed = false;

            switch ($suggestion->type) {
                case WafuRuleSuggestion::TYPE_MODULE_HARDENING:
                    if ($suggestion->target_key === 'enabled' && WafuService::isEnabled()) {
                        $markApplied = true;
                    } elseif ($suggestion->target_key === 'mode' && WafuService::getMode() === 'enforce') {
                        $markApplied = true;
                    } elseif ($suggestion->target_key === 'auto_block_enabled' && WafuService::isAutoBlockEnabled()) {
                        $markApplied = true;
                    } elseif ($module !== '' && in_array($module, WafuService::TOGGLEABLE_MODULES, true) && WafuService::isModuleEnabled($module)) {
                        $markApplied = true;
                    }
                    break;

                case WafuRuleSuggestion::TYPE_IP_BLOCK:
                    if ($value !== '' && WafuService::isIpWhitelisted($value)) {
                        $markDismissed = true;
                    } elseif ($value !== '' && WafuBlock::isBlocked($value)) {
                        $markApplied = true;
                    }
                    break;

                case WafuRuleSuggestion::TYPE_CIDR_BLOCK:
                    if ($value !== '' && WafuBlock::isBlocked($value)) {
                        $markApplied = true;
                    }
                    break;

                case WafuRuleSuggestion::TYPE_URI_DENY_PREFIX:
                    if ($value !== '' && in_array($value, $customPrefixes, true)) {
                        $markApplied = true;
                    }
                    break;

                case WafuRuleSuggestion::TYPE_CUSTOM_PATTERN:
                case WafuRuleSuggestion::TYPE_BAD_BOT_UA:
                    $targetMod = $suggestion->type === WafuRuleSuggestion::TYPE_BAD_BOT_UA ? 'bad_bots' : $module;
                    if ($value !== '' && $targetMod !== '' && in_array($value, WafuService::getCustomModulePatterns($targetMod), true)) {
                        $markApplied = true;
                    }
                    break;
            }

            if ($markApplied) {
                $suggestion->update([
                    'status'     => WafuRuleSuggestion::STATUS_APPLIED,
                    'applied_at' => now(),
                ]);
                $resolved++;
            } elseif ($markDismissed) {
                static::dismiss($suggestion);
                $resolved++;
            }
        }

        return $resolved;
    }

    /**
     * Bulk-apply high-confidence safe pending suggestions (excludes threshold tuning and false-positive reviews).
     *
     * @param int|null $adminId Admin user identifier.
     *
     * @return array{applied: int, skipped: int}
     */
    public static function applyHighConfidencePending(?int $adminId = null): array
    {
        $applied = 0;
        $skipped = 0;

        if (!static::tableExists('wafu_rule_suggestions')) {
            return ['applied' => 0, 'skipped' => 0];
        }

        $safeTypes = [
            WafuRuleSuggestion::TYPE_URI_DENY_PREFIX,
            WafuRuleSuggestion::TYPE_BAD_BOT_UA,
            WafuRuleSuggestion::TYPE_IP_BLOCK,
            WafuRuleSuggestion::TYPE_CIDR_BLOCK,
            WafuRuleSuggestion::TYPE_MODULE_HARDENING,
        ];

        $items = WafuRuleSuggestion::query()
            ->where('status', WafuRuleSuggestion::STATUS_PENDING)
            ->where('confidence', '>=', 85)
            ->whereIn('type', $safeTypes)
            ->orderByDesc('confidence')
            ->get();

        foreach ($items as $suggestion) {
            $result = static::apply($suggestion, null, $adminId);
            if (!empty($result['ok'])) {
                $applied++;
            } else {
                $skipped++;
            }
        }

        WafuService::forgetPostureCache();

        return ['applied' => $applied, 'skipped' => $skipped];
    }

    /**
     * Build contextual, non-persisted rule suggestions directly for a block dossier.
     *
     * @param string               $target  Blocked IP or CIDR.
     * @param array<string, mixed> $dossier Dossier returned by WafuThreatIntelService::getBlockDossier().
     *
     * @return array<int, array<string, mixed>>
     */
    public static function generateSuggestionsForIp(string $target, array $dossier): array
    {
        $items = [];
        $neighbors = (array) ($dossier['subnet_neighbors'] ?? []);
        $subnet = $dossier['subnet'] ?? null;

        if (
            empty($dossier['is_cidr'])
            && is_string($subnet)
            && !empty($dossier['subnet_is_public'])
            && count($neighbors) >= 2
            && !WafuBlock::isBlocked($subnet)
        ) {
            $items[] = [
                'type'      => WafuRuleSuggestion::TYPE_CIDR_BLOCK,
                'module'    => 'ip_blocklist',
                'severity'  => count($neighbors) >= 4 ? 'critical' : 'high',
                'title'     => trans('lavero-admin-wafu::wafu.sug_subnet_title', ['subnet' => $subnet]),
                'rationale' => trans('lavero-admin-wafu::wafu.sug_subnet_rationale', ['count' => count($neighbors) + 1]),
                'value'     => $subnet,
            ];
        }

        $customPrefixes = WafuService::getCustomUriDenyPrefixes();
        foreach ((array) ($dossier['top_uris'] ?? []) as $uriItem) {
            $uri = (string) ($uriItem['uri'] ?? '');
            $count = (int) ($uriItem['count'] ?? 0);
            if ($count < 2) {
                continue;
            }

            foreach (self::KNOWN_PROBE_PREFIXES as $prefix) {
                if (stripos($uri, $prefix) === 0 && !in_array($prefix, $customPrefixes, true)) {
                    $items[] = [
                        'type'      => WafuRuleSuggestion::TYPE_URI_DENY_PREFIX,
                        'module'    => 'uri_rules',
                        'severity'  => 'high',
                        'title'     => trans('lavero-admin-wafu::wafu.sug_uri_title', ['prefix' => $prefix]),
                        'rationale' => trans('lavero-admin-wafu::wafu.sug_uri_rationale', ['count' => $count]),
                        'value'     => $prefix,
                    ];
                    break;
                }
            }
        }

        $existingBotPatterns = WafuService::getCustomModulePatterns('bad_bots');
        foreach ((array) ($dossier['user_agents'] ?? []) as $uaItem) {
            $class = $uaItem['classification'] ?? [];
            $marker = (string) ($class['marker'] ?? '');
            $type = (string) ($class['type'] ?? '');
            $count = (int) ($uaItem['count'] ?? 0);

            if (in_array($type, ['scanner', 'script'], true) && $marker !== '' && $count >= 2) {
                $pattern = static::buildSafePattern('contains', $marker);
                if ($pattern !== '' && !in_array($pattern, $existingBotPatterns, true)) {
                    $items[] = [
                        'type'      => WafuRuleSuggestion::TYPE_BAD_BOT_UA,
                        'module'    => 'bad_bots',
                        'severity'  => $type === 'scanner' ? 'high' : 'medium',
                        'title'     => trans('lavero-admin-wafu::wafu.sug_bot_title', ['marker' => $marker]),
                        'rationale' => trans('lavero-admin-wafu::wafu.sug_bot_rationale', ['count' => $count]),
                        'value'     => $pattern,
                    ];
                }
            }
        }

        $seen = [];
        $unique = [];
        foreach ($items as $item) {
            $key = $item['type'] . '|' . $item['value'];
            if (!isset($seen[$key])) {
                $seen[$key] = true;
                $unique[] = $item;
            }
        }

        return array_slice($unique, 0, 6);
    }

    /**
     * Test how a proposed rule would match historical WAF events (dry-run preview).
     *
     * @param string      $type      Suggestion or rule type.
     * @param string|null $module    Target module.
     * @param string      $ruleValue Proposed rule value.
     * @param int         $days      Lookback window in days.
     *
     * @return array{ok: bool, error: string|null, matched_events: int, unique_ips: int, samples: array<int, array<string, mixed>>}
     */
    public static function dryRun(string $type, ?string $module, string $ruleValue, int $days = 30): array
    {
        $ruleValue = trim($ruleValue);
        if ($ruleValue === '') {
            return ['ok' => false, 'error' => trans('lavero-admin-wafu::wafu.sug_empty_value'), 'matched_events' => 0, 'unique_ips' => 0, 'samples' => []];
        }

        if (in_array($type, [WafuRuleSuggestion::TYPE_CUSTOM_PATTERN, WafuRuleSuggestion::TYPE_BAD_BOT_UA], true)) {
            if (@preg_match($ruleValue, '') === false) {
                return ['ok' => false, 'error' => trans('lavero-admin-wafu::wafu.sug_invalid_regex'), 'matched_events' => 0, 'unique_ips' => 0, 'samples' => []];
            }
        }

        if (!static::tableExists('wafu_events')) {
            return ['ok' => true, 'error' => null, 'matched_events' => 0, 'unique_ips' => 0, 'samples' => []];
        }

        $since = now()->subDays(max(1, min(90, $days)));
        if ($type === WafuRuleSuggestion::TYPE_CUSTOM_PATTERN) {
            $events = WafuEvent::query()
                ->select(['id', 'ip', 'method', 'uri', 'module', 'user_agent', 'reason', 'payload'])
                ->where('created_at', '>=', $since)
                ->orderBy('id', 'desc')
                ->limit(1500)
                ->cursor();
        } else {
            $events = WafuEvent::query()
                ->select(['id', 'ip', 'method', 'uri', 'module', 'user_agent'])
                ->where('created_at', '>=', $since)
                ->orderBy('id', 'desc')
                ->limit(2000)
                ->get();
        }

        $matched = 0;
        $ips = [];
        $samples = [];

        foreach ($events as $event) {
            $hit = false;

            if ($type === WafuRuleSuggestion::TYPE_URI_DENY_PREFIX) {
                $path = WafuThreatIntelService::extractPath((string) $event->uri);
                $hit = stripos($path, $ruleValue) === 0;
            } elseif ($type === WafuRuleSuggestion::TYPE_IP_BLOCK) {
                $hit = (string) $event->ip === $ruleValue;
            } elseif ($type === WafuRuleSuggestion::TYPE_CIDR_BLOCK) {
                $hit = WafuBlock::ipMatchesCidr((string) $event->ip, $ruleValue);
            } elseif ($type === WafuRuleSuggestion::TYPE_BAD_BOT_UA) {
                $hit = @preg_match($ruleValue, (string) ($event->user_agent ?? '')) === 1;
            } elseif ($type === WafuRuleSuggestion::TYPE_CUSTOM_PATTERN) {
                $haystack = implode("\n", array_filter([
                    (string) $event->uri,
                    (string) ($event->user_agent ?? ''),
                    (string) ($event->reason ?? ''),
                    is_array($event->payload) ? (string) json_encode($event->payload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES) : '',
                ]));
                $hit = @preg_match($ruleValue, $haystack) === 1;
            }

            if ($hit) {
                $matched++;
                $ips[(string) $event->ip] = true;
                if (count($samples) < 5) {
                    $samples[] = [
                        'id'     => $event->id,
                        'ip'     => (string) $event->ip,
                        'method' => (string) $event->method,
                        'uri'    => mb_substr((string) $event->uri, 0, 120),
                        'module' => (string) $event->module,
                    ];
                }
            }
        }

        return [
            'ok'             => true,
            'error'          => null,
            'matched_events' => $matched,
            'unique_ips'     => count($ips),
            'samples'        => $samples,
        ];
    }

    /**
     * Apply a suggestion to live WAF settings or the IP blocklist.
     *
     * @param WafuRuleSuggestion $suggestion    Suggestion record.
     * @param string|null        $overrideValue Optional edited rule value from the admin.
     * @param int|null           $adminId       Admin user identifier.
     *
     * @return array{ok: bool, message: string}
     */
    public static function apply(WafuRuleSuggestion $suggestion, ?string $overrideValue = null, ?int $adminId = null): array
    {
        $previousValue = trim((string) $suggestion->rule_value);
        $value = trim($overrideValue !== null && trim($overrideValue) !== '' ? $overrideValue : $previousValue);
        $module = (string) ($suggestion->module ?? '');
        $wasApplied = $suggestion->status === WafuRuleSuggestion::STATUS_APPLIED;
        $valueChanged = $wasApplied && $previousValue !== '' && $previousValue !== $value;
        $targetModule = $module;

        if ($value === '') {
            return ['ok' => false, 'message' => trans('lavero-admin-wafu::wafu.sug_empty_value')];
        }

        switch ($suggestion->type) {
            case WafuRuleSuggestion::TYPE_URI_DENY_PREFIX:
                $value = WafuService::normalizeUriPrefix($value);
                if ($value === '') {
                    return ['ok' => false, 'message' => trans('lavero-admin-wafu::wafu.sug_empty_value')];
                }
                break;

            case WafuRuleSuggestion::TYPE_CUSTOM_PATTERN:
            case WafuRuleSuggestion::TYPE_BAD_BOT_UA:
                $targetModule = $suggestion->type === WafuRuleSuggestion::TYPE_BAD_BOT_UA ? 'bad_bots' : $module;
                if (!in_array($targetModule, self::PATTERN_MODULES, true)) {
                    $targetModule = 'uri_rules';
                }
                if (
                    @preg_match($value, '') === false
                    || (($value[0] ?? '') !== '/' && ($value[0] ?? '') !== '#')
                ) {
                    return ['ok' => false, 'message' => trans('lavero-admin-wafu::wafu.sug_invalid_regex')];
                }
                break;

            case WafuRuleSuggestion::TYPE_IP_BLOCK:
                if (filter_var($value, FILTER_VALIDATE_IP) === false) {
                    return ['ok' => false, 'message' => trans('lavero-admin-wafu::wafu.sug_invalid_ip')];
                }
                if (WafuService::isIpWhitelisted($value)) {
                    return ['ok' => false, 'message' => trans('lavero-admin-wafu::wafu.sug_ip_whitelisted')];
                }
                break;

            case WafuRuleSuggestion::TYPE_CIDR_BLOCK:
                if (!str_contains($value, '/') || !WafuThreatIntelService::isPublicCidr($value)) {
                    return ['ok' => false, 'message' => trans('lavero-admin-wafu::wafu.sug_invalid_cidr')];
                }
                break;

            case WafuRuleSuggestion::TYPE_MODULE_HARDENING:
                break;

            case WafuRuleSuggestion::TYPE_RATE_LIMIT_TUNING:
            case WafuRuleSuggestion::TYPE_NOT_FOUND_TUNING:
                if (!ctype_digit($value) || (int) $value < 1) {
                    return ['ok' => false, 'message' => trans('lavero-admin-wafu::wafu.sug_invalid_number')];
                }
                break;

            case WafuRuleSuggestion::TYPE_FALSE_POSITIVE_REVIEW:
                return ['ok' => false, 'message' => trans('lavero-admin-wafu::wafu.sug_manual_review_only')];

            default:
                return ['ok' => false, 'message' => trans('lavero-admin-wafu::wafu.sug_unsupported_type')];
        }

        $fingerprint = $suggestion->fingerprint;
        $newFingerprint = WafuRuleSuggestion::makeFingerprint($suggestion->type, $suggestion->module, $value);
        if ($newFingerprint !== $fingerprint) {
            $collision = WafuRuleSuggestion::query()
                ->where('fingerprint', $newFingerprint)
                ->where($suggestion->getKeyName(), '!=', $suggestion->getKey())
                ->exists();
            if ($collision) {
                return ['ok' => false, 'message' => trans('lavero-admin-wafu::wafu.sug_duplicate_value')];
            }
            $fingerprint = $newFingerprint;
        }

        switch ($suggestion->type) {
            case WafuRuleSuggestion::TYPE_URI_DENY_PREFIX:
                if ($valueChanged) {
                    WafuService::removeCustomUriDenyPrefix($previousValue);
                }
                WafuService::addCustomUriDenyPrefix($value);
                WafuSetting::set('mod_uri_rules', true);
                break;

            case WafuRuleSuggestion::TYPE_CUSTOM_PATTERN:
            case WafuRuleSuggestion::TYPE_BAD_BOT_UA:
                if ($valueChanged) {
                    WafuService::removeCustomModulePattern($targetModule, $previousValue);
                }
                WafuService::addCustomModulePattern($targetModule, $value);
                WafuSetting::set("mod_{$targetModule}", true);
                break;

            case WafuRuleSuggestion::TYPE_IP_BLOCK:
                if ($valueChanged) {
                    static::removeAppliedIpBlock($previousValue);
                }
                WafuBlock::block($value, static::appliedBlockReason($suggestion, false));
                break;

            case WafuRuleSuggestion::TYPE_CIDR_BLOCK:
                if ($valueChanged) {
                    static::removeAppliedIpBlock($previousValue);
                }
                WafuBlock::block($value, static::appliedBlockReason($suggestion, true));
                break;

            case WafuRuleSuggestion::TYPE_MODULE_HARDENING:
                if ($suggestion->target_key === 'mode') {
                    WafuSetting::set('mode', 'enforce');
                } elseif ($suggestion->target_key === 'enabled') {
                    WafuSetting::set('enabled', true);
                } elseif ($suggestion->target_key === 'auto_block_enabled') {
                    WafuSetting::set('auto_block_enabled', true);
                } elseif ($module !== '' && in_array($module, WafuService::TOGGLEABLE_MODULES, true)) {
                    WafuSetting::set("mod_{$module}", true);
                    if ($value === 'block') {
                        WafuSetting::set("mod_{$module}_action", 'block');
                    }
                }
                break;

            case WafuRuleSuggestion::TYPE_RATE_LIMIT_TUNING:
                WafuSetting::set('rate_limit_limit', max(10, (int) $value));
                break;

            case WafuRuleSuggestion::TYPE_NOT_FOUND_TUNING:
                WafuSetting::set('not_found_threshold', max(5, (int) $value));
                break;
        }

        WafuService::forgetKernel();

        $suggestion->update([
            'fingerprint'  => $fingerprint,
            'rule_value'   => $value,
            'status'       => WafuRuleSuggestion::STATUS_APPLIED,
            'applied_at'   => now(),
            'applied_by'   => $adminId,
            'dismissed_at' => null,
        ]);

        return ['ok' => true, 'message' => trans('lavero-admin-wafu::wafu.sug_applied_msg')];
    }

    /**
     * Edit the stored rule value of a suggestion without changing its status.
     *
     * @param WafuRuleSuggestion $suggestion Suggestion record.
     * @param string             $value      New rule value.
     *
     * @return array{ok: bool, message: string}
     */
    public static function updateValue(WafuRuleSuggestion $suggestion, string $value): array
    {
        $value = trim($value);
        if ($value === '') {
            return ['ok' => false, 'message' => trans('lavero-admin-wafu::wafu.sug_empty_value')];
        }

        switch ($suggestion->type) {
            case WafuRuleSuggestion::TYPE_URI_DENY_PREFIX:
                $normalized = WafuService::normalizeUriPrefix($value);
                if ($normalized === '') {
                    return ['ok' => false, 'message' => trans('lavero-admin-wafu::wafu.sug_empty_value')];
                }
                $value = $normalized;
                break;

            case WafuRuleSuggestion::TYPE_CUSTOM_PATTERN:
            case WafuRuleSuggestion::TYPE_BAD_BOT_UA:
                if (WafuService::normalizeCustomPattern($value) === '') {
                    return ['ok' => false, 'message' => trans('lavero-admin-wafu::wafu.sug_invalid_regex')];
                }
                break;

            case WafuRuleSuggestion::TYPE_IP_BLOCK:
                if (filter_var($value, FILTER_VALIDATE_IP) === false) {
                    return ['ok' => false, 'message' => trans('lavero-admin-wafu::wafu.sug_invalid_ip')];
                }
                break;

            case WafuRuleSuggestion::TYPE_CIDR_BLOCK:
                if (!str_contains($value, '/') || !WafuThreatIntelService::isPublicCidr($value)) {
                    return ['ok' => false, 'message' => trans('lavero-admin-wafu::wafu.sug_invalid_cidr')];
                }
                break;

            case WafuRuleSuggestion::TYPE_RATE_LIMIT_TUNING:
            case WafuRuleSuggestion::TYPE_NOT_FOUND_TUNING:
                if (!ctype_digit($value) || (int) $value < 1) {
                    return ['ok' => false, 'message' => trans('lavero-admin-wafu::wafu.sug_invalid_number')];
                }
                break;
        }

        $fingerprint = WafuRuleSuggestion::makeFingerprint($suggestion->type, $suggestion->module, $value);
        if ($fingerprint !== $suggestion->fingerprint) {
            $collision = WafuRuleSuggestion::query()
                ->where('fingerprint', $fingerprint)
                ->where($suggestion->getKeyName(), '!=', $suggestion->getKey())
                ->exists();
            if ($collision) {
                return ['ok' => false, 'message' => trans('lavero-admin-wafu::wafu.sug_duplicate_value')];
            }
        }

        $suggestion->update([
            'fingerprint' => $fingerprint,
            'rule_value'  => $value,
        ]);

        return ['ok' => true, 'message' => trans('lavero-admin-wafu::wafu.sug_updated_msg')];
    }

    /**
     * Dismiss a rule suggestion so it stays hidden from the pending queue.
     *
     * @param WafuRuleSuggestion $suggestion Suggestion record.
     *
     * @return void
     */
    public static function dismiss(WafuRuleSuggestion $suggestion): void
    {
        $suggestion->update([
            'status'       => WafuRuleSuggestion::STATUS_DISMISSED,
            'dismissed_at' => now(),
        ]);

        WafuService::forgetPostureCache();
    }

    /**
     * Return a suggestion (applied or dismissed) back to the pending queue.
     *
     * @param WafuRuleSuggestion $suggestion Suggestion record.
     *
     * @return void
     */
    public static function reset(WafuRuleSuggestion $suggestion): void
    {
        $suggestion->update([
            'status'       => WafuRuleSuggestion::STATUS_PENDING,
            'applied_at'   => null,
            'applied_by'   => null,
            'dismissed_at' => null,
        ]);

        WafuService::forgetPostureCache();
    }

    /**
     * Revert the live effect of an applied suggestion (when removable) and reopen it as pending.
     *
     * @param WafuRuleSuggestion $suggestion Suggestion record.
     *
     * @return array{ok: bool, message: string, reverted: bool}
     */
    public static function revert(WafuRuleSuggestion $suggestion): array
    {
        $value = trim((string) $suggestion->rule_value);
        $module = (string) ($suggestion->module ?? '');
        $reverted = false;

        if ($value !== '') {
            switch ($suggestion->type) {
                case WafuRuleSuggestion::TYPE_URI_DENY_PREFIX:
                    $reverted = WafuService::removeCustomUriDenyPrefix($value);
                    break;

                case WafuRuleSuggestion::TYPE_CUSTOM_PATTERN:
                case WafuRuleSuggestion::TYPE_BAD_BOT_UA:
                    $targetModule = $suggestion->type === WafuRuleSuggestion::TYPE_BAD_BOT_UA ? 'bad_bots' : $module;
                    if (in_array($targetModule, self::PATTERN_MODULES, true)) {
                        $reverted = WafuService::removeCustomModulePattern($targetModule, $value);
                    }
                    break;

                case WafuRuleSuggestion::TYPE_IP_BLOCK:
                case WafuRuleSuggestion::TYPE_CIDR_BLOCK:
                    $reverted = static::removeAppliedIpBlock($value);
                    break;
            }
        }

        WafuService::forgetKernel();
        static::reset($suggestion);

        return [
            'ok'       => true,
            'reverted' => $reverted,
            'message'  => $reverted
                ? trans('lavero-admin-wafu::wafu.sug_reverted_msg')
                : trans('lavero-admin-wafu::wafu.sug_reopened_msg'),
        ];
    }

    /**
     * Build the block reason used when a suggestion blocks an IP or subnet.
     *
     * @param WafuRuleSuggestion $suggestion  Suggestion record.
     * @param bool               $isSubnet    Whether the target is a CIDR subnet.
     *
     * @return string
     */
    protected static function appliedBlockReason(WafuRuleSuggestion $suggestion, bool $isSubnet): string
    {
        if ($isSubnet) {
            return 'Applied subnet block from Security Center: ' . mb_substr((string) $suggestion->title, 0, 160);
        }

        return 'Applied from Security Center: ' . mb_substr((string) $suggestion->title, 0, 180);
    }

    /**
     * Remove an IP/CIDR block previously created by applying a suggestion.
     *
     * @param string $value IP or CIDR value.
     *
     * @return bool
     */
    protected static function removeAppliedIpBlock(string $value): bool
    {
        $value = trim($value);
        if ($value === '') {
            return false;
        }

        try {
            $record = WafuBlock::query()->where('ip', $value)->first();
            if ($record === null || !$record->is_blocked) {
                return false;
            }

            $reason = (string) $record->reason;
            $isApplied = str_starts_with($reason, 'Applied from Security Center:')
                || str_starts_with($reason, 'Applied subnet block from Security Center:');

            if (!$isApplied) {
                return false;
            }

            WafuBlock::unblock($value);

            return true;
        } catch (\Throwable) {
            return false;
        }
    }

    /**
     * Convert a human-friendly match rule into a validated PCRE regex pattern.
     *
     * @param string $matchType Match mode (`contains`, `prefix`, `exact`, or `regex`).
     * @param string $value     Raw user value.
     *
     * @return string Valid PCRE regex or empty string when invalid.
     */
    public static function buildSafePattern(string $matchType, string $value): string
    {
        $value = trim($value);
        if ($value === '') {
            return '';
        }

        $pattern = match ($matchType) {
            'contains' => '#' . preg_quote($value, '#') . '#i',
            'prefix'   => '#^' . preg_quote($value, '#') . '#i',
            'exact'    => '#^' . preg_quote($value, '#') . '$#i',
            'regex'    => static::normalizeRegexInput($value),
            default    => '',
        };

        if ($pattern === '' || @preg_match($pattern, '') === false) {
            return '';
        }

        return $pattern;
    }

    /**
     * Normalize a raw regex input into a delimiter form accepted by the WAFU core.
     *
     * @param string $value Raw regex with or without delimiters.
     *
     * @return string Valid PCRE pattern or empty string.
     */
    protected static function normalizeRegexInput(string $value): string
    {
        $value = trim($value);
        if ($value === '') {
            return '';
        }

        $first = $value[0];
        if ($first === '/' || $first === '#') {
            return @preg_match($value, '') !== false ? $value : '';
        }

        $wrapped = '#' . $value . '#';

        return @preg_match($wrapped, '') !== false ? $wrapped : '';
    }

    /**
     * Detect configuration hardening recommendations.
     *
     * @return array<int, array<string, mixed>>
     */
    protected static function detectHardeningCandidates(): array
    {
        $out = [];

        if (!WafuService::isEnabled()) {
            $out[] = [
                'type'           => WafuRuleSuggestion::TYPE_MODULE_HARDENING,
                'module'         => 'firewall',
                'severity'       => 'critical',
                'confidence'     => 100,
                'title'          => trans('lavero-admin-wafu::wafu.sug_enable_waf_title'),
                'rationale'      => trans('lavero-admin-wafu::wafu.sug_enable_waf_rationale'),
                'target_key'     => 'enabled',
                'rule_value'     => '1',
                'evidence_count' => 1,
                'evidence'       => [],
            ];
        }

        if (WafuService::getMode() === 'report') {
            $out[] = [
                'type'           => WafuRuleSuggestion::TYPE_MODULE_HARDENING,
                'module'         => 'firewall',
                'severity'       => 'high',
                'confidence'     => 95,
                'title'          => trans('lavero-admin-wafu::wafu.sug_enforce_mode_title'),
                'rationale'      => trans('lavero-admin-wafu::wafu.sug_enforce_mode_rationale'),
                'target_key'     => 'mode',
                'rule_value'     => 'enforce',
                'evidence_count' => 1,
                'evidence'       => [],
            ];
        }

        if (!WafuService::isAutoBlockEnabled()) {
            $out[] = [
                'type'           => WafuRuleSuggestion::TYPE_MODULE_HARDENING,
                'module'         => 'ip_blocklist',
                'severity'       => 'medium',
                'confidence'     => 85,
                'title'          => trans('lavero-admin-wafu::wafu.sug_autoblock_title'),
                'rationale'      => trans('lavero-admin-wafu::wafu.sug_autoblock_rationale'),
                'target_key'     => 'auto_block_enabled',
                'rule_value'     => '1',
                'evidence_count' => 1,
                'evidence'       => [],
            ];
        }

        foreach (WafuThreatIntelService::CRITICAL_MODULES as $mod) {
            if (!WafuService::isModuleEnabled($mod)) {
                $out[] = [
                    'type'           => WafuRuleSuggestion::TYPE_MODULE_HARDENING,
                    'module'         => $mod,
                    'severity'       => 'critical',
                    'confidence'     => 95,
                    'title'          => trans('lavero-admin-wafu::wafu.sug_enable_module_title', ['module' => $mod]),
                    'rationale'      => trans('lavero-admin-wafu::wafu.sug_enable_module_rationale', ['module' => $mod]),
                    'target_key'     => "mod_{$mod}",
                    'rule_value'     => 'block',
                    'evidence_count' => 1,
                    'evidence'       => [],
                ];
            }
        }

        return $out;
    }

    /**
     * Detect frequently probed sensitive URI prefixes not yet in custom deny prefixes.
     *
     * @param \Illuminate\Support\Collection<int, WafuEvent> $events Recent events.
     *
     * @return array<int, array<string, mixed>>
     */
    protected static function detectUriProbeCandidates($events): array
    {
        $existing = WafuService::getCustomUriDenyPrefixes();
        $excluded = WafuService::getExcludedRoutes();
        $hits = [];
        $samples = [];
        $emergingHits = [];
        $emergingIps = [];
        $emergingSamples = [];
        $probeModules = ['not_found_abuse', 'uri_rules', 'lfi', 'path_traversal'];

        foreach ($events as $event) {
            $path = WafuThreatIntelService::extractPath((string) $event->uri);
            $matchedKnown = false;

            foreach (self::KNOWN_PROBE_PREFIXES as $prefix) {
                if (stripos($path, $prefix) === 0 && !in_array($prefix, $existing, true)) {
                    $hits[$prefix] = ($hits[$prefix] ?? 0) + 1;
                    $samples[$prefix][(string) $event->ip] = $path;
                    $matchedKnown = true;
                    break;
                }
            }

            if ($matchedKnown || $path === '/' || !in_array((string) $event->module, $probeModules, true)) {
                continue;
            }

            $segments = array_values(array_filter(explode('/', ltrim($path, '/')), static fn (string $s) => $s !== ''));
            if (empty($segments)) {
                continue;
            }

            $candidatePrefix = '/' . implode('/', array_slice($segments, 0, min(2, count($segments))));
            if (
                in_array($candidatePrefix, $existing, true)
                || in_array($candidatePrefix, $excluded, true)
                || in_array(ltrim($candidatePrefix, '/'), $excluded, true)
            ) {
                continue;
            }

            $emergingHits[$candidatePrefix] = ($emergingHits[$candidatePrefix] ?? 0) + 1;
            $emergingIps[$candidatePrefix][(string) $event->ip] = true;
            $emergingSamples[$candidatePrefix][(string) $event->ip] = $path;
        }

        $out = [];
        foreach ($hits as $prefix => $count) {
            if ($count < 2) {
                continue;
            }
            $out[] = [
                'type'           => WafuRuleSuggestion::TYPE_URI_DENY_PREFIX,
                'module'         => 'uri_rules',
                'severity'       => $count >= 10 ? 'critical' : 'high',
                'confidence'     => min(98, 68 + $count * 3),
                'title'          => trans('lavero-admin-wafu::wafu.sug_uri_title', ['prefix' => $prefix]),
                'rationale'      => trans('lavero-admin-wafu::wafu.sug_uri_rationale', ['count' => $count]),
                'target_key'     => 'uri_rules_deny_prefix',
                'rule_value'     => $prefix,
                'evidence_count' => $count,
                'evidence'       => [
                    'unique_ips' => count($samples[$prefix] ?? []),
                    'samples'    => array_slice(array_values($samples[$prefix] ?? []), 0, 5),
                ],
            ];
        }

        foreach ($emergingHits as $prefix => $count) {
            $uniqueIps = count($emergingIps[$prefix] ?? []);
            if ($count < 5 || $uniqueIps < 3 || isset($hits[$prefix])) {
                continue;
            }
            $out[] = [
                'type'           => WafuRuleSuggestion::TYPE_URI_DENY_PREFIX,
                'module'         => 'uri_rules',
                'severity'       => $count >= 15 ? 'critical' : 'high',
                'confidence'     => min(92, 62 + $count * 2 + $uniqueIps * 3),
                'title'          => trans('lavero-admin-wafu::wafu.sug_uri_title', ['prefix' => $prefix]),
                'rationale'      => trans('lavero-admin-wafu::wafu.sug_uri_rationale', ['count' => $count]),
                'target_key'     => 'uri_rules_deny_prefix',
                'rule_value'     => $prefix,
                'evidence_count' => $count,
                'evidence'       => [
                    'unique_ips' => $uniqueIps,
                    'emerging'   => true,
                    'samples'    => array_slice(array_values($emergingSamples[$prefix] ?? []), 0, 5),
                ],
            ];
        }

        return $out;
    }

    /**
     * Detect offensive scanner or script User-Agent markers not yet covered by custom rules.
     *
     * @param \Illuminate\Support\Collection<int, WafuEvent> $events Recent events.
     *
     * @return array<int, array<string, mixed>>
     */
    protected static function detectBadBotUaCandidates($events): array
    {
        $existing = WafuService::getCustomModulePatterns('bad_bots');
        $markerHits = [];
        $markerType = [];
        $markerSamples = [];

        foreach ($events as $event) {
            $ua = trim((string) ($event->user_agent ?? ''));
            if ($ua === '') {
                continue;
            }

            $class = WafuThreatIntelService::classifyUserAgent($ua);
            $marker = (string) ($class['marker'] ?? '');
            if (!in_array($class['type'], ['scanner', 'script'], true) || $marker === '') {
                continue;
            }

            $markerHits[$marker] = ($markerHits[$marker] ?? 0) + 1;
            $markerType[$marker] = $class['type'];
            if (count($markerSamples[$marker] ?? []) < 3) {
                $markerSamples[$marker][] = mb_substr($ua, 0, 140);
            }
        }

        $out = [];
        foreach ($markerHits as $marker => $count) {
            if ($count < 3) {
                continue;
            }

            $pattern = static::buildSafePattern('contains', $marker);
            if ($pattern === '' || in_array($pattern, $existing, true)) {
                continue;
            }

            $isScanner = ($markerType[$marker] ?? '') === 'scanner';
            $out[] = [
                'type'           => WafuRuleSuggestion::TYPE_BAD_BOT_UA,
                'module'         => 'bad_bots',
                'severity'       => $isScanner ? 'high' : 'medium',
                'confidence'     => min(96, ($isScanner ? 80 : 62) + $count * 2),
                'title'          => trans('lavero-admin-wafu::wafu.sug_bot_title', ['marker' => $marker]),
                'rationale'      => trans('lavero-admin-wafu::wafu.sug_bot_rationale', ['count' => $count]),
                'target_key'     => 'mod_bad_bots_custom_patterns',
                'rule_value'     => $pattern,
                'evidence_count' => $count,
                'evidence'       => [
                    'samples' => $markerSamples[$marker] ?? [],
                ],
            ];
        }

        return $out;
    }

    /**
     * Detect unblocked repeat offender IPs.
     *
     * @param \Illuminate\Support\Collection<int, WafuEvent> $events Recent events.
     *
     * @return array<int, array<string, mixed>>
     */
    protected static function detectRepeatOffenderCandidates($events): array
    {
        $byIp = [];
        foreach ($events as $event) {
            $ip = (string) $event->ip;
            if ($ip === '') {
                continue;
            }
            $byIp[$ip]['count'] = ($byIp[$ip]['count'] ?? 0) + 1;
            $byIp[$ip]['modules'][(string) $event->module] = true;
        }

        $out = [];
        foreach ($byIp as $ip => $stats) {
            $count = (int) ($stats['count'] ?? 0);
            $modCount = count($stats['modules'] ?? []);
            if ($count < 4 && $modCount < 3) {
                continue;
            }
            if (WafuBlock::isBlocked($ip) || WafuService::isIpWhitelisted($ip) || !WafuThreatIntelService::isPublicIp($ip)) {
                continue;
            }

            $out[] = [
                'type'           => WafuRuleSuggestion::TYPE_IP_BLOCK,
                'module'         => 'ip_blocklist',
                'severity'       => $count >= 15 || $modCount >= 3 ? 'critical' : 'high',
                'confidence'     => min(98, 70 + $count * 2 + $modCount * 5),
                'title'          => trans('lavero-admin-wafu::wafu.sug_ip_title', ['ip' => $ip]),
                'rationale'      => trans('lavero-admin-wafu::wafu.sug_ip_rationale', ['count' => $count, 'modules' => $modCount]),
                'target_key'     => 'wafu_blocks',
                'rule_value'     => $ip,
                'evidence_count' => $count,
                'evidence'       => [
                    'modules' => array_keys($stats['modules'] ?? []),
                ],
            ];
        }

        return $out;
    }

    /**
     * Detect coordinated attack waves originating from the same /24 or /64 subnet.
     *
     * @param \Illuminate\Support\Collection<int, WafuEvent> $events             Recent events.
     * @param int                                            $autoBlockedSubnets Counter incremented when predictive auto-block triggers.
     *
     * @return array<int, array<string, mixed>>
     */
    protected static function detectSubnetWaveCandidates($events, int &$autoBlockedSubnets): array
    {
        $subnets = [];
        foreach ($events as $event) {
            $ip = (string) $event->ip;
            $subnet = WafuThreatIntelService::subnetForIp($ip);
            if ($subnet === null || !WafuThreatIntelService::isPublicCidr($subnet) || WafuService::isIpWhitelisted($ip)) {
                continue;
            }

            $subnets[$subnet]['ips'][$ip] = true;
            $subnets[$subnet]['count'] = ($subnets[$subnet]['count'] ?? 0) + 1;
        }

        $out = [];
        $predictiveAuto = WafuService::isPredictiveAutoBlockEnabled() && WafuService::getMode() === 'enforce';

        foreach ($subnets as $subnet => $info) {
            $distinctIps = count($info['ips'] ?? []);
            $totalHits = (int) ($info['count'] ?? 0);
            if ($distinctIps < 3 || WafuBlock::isBlocked($subnet)) {
                continue;
            }

            if ($predictiveAuto && $distinctIps >= 5 && $totalHits >= 20) {
                WafuBlock::block($subnet, "Predictive auto-block: {$distinctIps} attacking IPs ({$totalHits} events)");
                $autoBlockedSubnets++;
                continue;
            }

            $out[] = [
                'type'           => WafuRuleSuggestion::TYPE_CIDR_BLOCK,
                'module'         => 'ip_blocklist',
                'severity'       => $distinctIps >= 5 ? 'critical' : 'high',
                'confidence'     => min(95, 65 + $distinctIps * 6),
                'title'          => trans('lavero-admin-wafu::wafu.sug_subnet_title', ['subnet' => $subnet]),
                'rationale'      => trans('lavero-admin-wafu::wafu.sug_subnet_rationale', ['count' => $distinctIps]),
                'target_key'     => 'wafu_blocks',
                'rule_value'     => $subnet,
                'evidence_count' => $totalHits,
                'evidence'       => [
                    'distinct_ips' => $distinctIps,
                    'sample_ips'   => array_slice(array_keys($info['ips'] ?? []), 0, 8),
                ],
            ];
        }

        return $out;
    }

    /**
     * Suggest tighter rate_limit or not_found_abuse thresholds when spikes occur.
     *
     * @param \Illuminate\Support\Collection<int, WafuEvent> $events Recent events.
     *
     * @return array<int, array<string, mixed>>
     */
    protected static function detectThresholdTuningCandidates($events): array
    {
        $out = [];
        $rateHits = $events->where('module', 'rate_limit')->count();
        $currentRateLimit = (int) WafuSetting::get('rate_limit_limit', config('wafu.modules.rate_limit.limit', 120));

        if ($rateHits >= 20 && $currentRateLimit > 60) {
            $suggested = max(30, (int) round($currentRateLimit * 0.7));
            $out[] = [
                'type'           => WafuRuleSuggestion::TYPE_RATE_LIMIT_TUNING,
                'module'         => 'rate_limit',
                'severity'       => 'medium',
                'confidence'     => 72,
                'title'          => trans('lavero-admin-wafu::wafu.sug_rate_limit_title', ['limit' => $suggested]),
                'rationale'      => trans('lavero-admin-wafu::wafu.sug_rate_limit_rationale', ['hits' => $rateHits, 'current' => $currentRateLimit]),
                'target_key'     => 'rate_limit_limit',
                'rule_value'     => (string) $suggested,
                'evidence_count' => $rateHits,
                'evidence'       => ['current_limit' => $currentRateLimit, 'suggested_limit' => $suggested],
            ];
        }

        $nfHits = $events->where('module', 'not_found_abuse')->count();
        $currentNfThreshold = (int) WafuSetting::get('not_found_threshold', config('wafu.modules.not_found_abuse.threshold', 20));

        if ($nfHits >= 15 && $currentNfThreshold > 12) {
            $suggested = max(8, (int) round($currentNfThreshold * 0.65));
            $out[] = [
                'type'           => WafuRuleSuggestion::TYPE_NOT_FOUND_TUNING,
                'module'         => 'not_found_abuse',
                'severity'       => 'medium',
                'confidence'     => 70,
                'title'          => trans('lavero-admin-wafu::wafu.sug_not_found_title', ['threshold' => $suggested]),
                'rationale'      => trans('lavero-admin-wafu::wafu.sug_not_found_rationale', ['hits' => $nfHits, 'current' => $currentNfThreshold]),
                'target_key'     => 'not_found_threshold',
                'rule_value'     => (string) $suggested,
                'evidence_count' => $nfHits,
                'evidence'       => ['current_threshold' => $currentNfThreshold, 'suggested_threshold' => $suggested],
            ];
        }

        return $out;
    }

    /**
     * Flag high-volume blocks on a single non-probe route for manual false-positive review.
     *
     * @param \Illuminate\Support\Collection<int, WafuEvent> $events Recent events.
     *
     * @return array<int, array<string, mixed>>
     */
    protected static function detectFalsePositiveCandidates($events): array
    {
        $byRoute = [];
        foreach ($events as $event) {
            if (!$event->blocked) {
                continue;
            }
            $path = WafuThreatIntelService::extractPath((string) $event->uri);
            if ($path === '/' || in_array($event->module, ['ip_blocklist', 'bad_bots', 'uri_rules'], true)) {
                continue;
            }
            $byRoute[$path]['count'] = ($byRoute[$path]['count'] ?? 0) + 1;
            $byRoute[$path]['ips'][(string) $event->ip] = true;
            $byRoute[$path]['modules'][(string) $event->module] = true;
        }

        $out = [];
        foreach ($byRoute as $path => $info) {
            $count = (int) ($info['count'] ?? 0);
            $uniqueIps = count($info['ips'] ?? []);
            if ($count < 25 || $uniqueIps < 5) {
                continue;
            }

            $out[] = [
                'type'           => WafuRuleSuggestion::TYPE_FALSE_POSITIVE_REVIEW,
                'module'         => array_key_first($info['modules'] ?? []) ?: null,
                'severity'       => 'low',
                'confidence'     => 55,
                'title'          => trans('lavero-admin-wafu::wafu.sug_fp_title', ['route' => $path]),
                'rationale'      => trans('lavero-admin-wafu::wafu.sug_fp_rationale', ['count' => $count, 'ips' => $uniqueIps]),
                'target_key'     => 'excluded_routes',
                'rule_value'     => $path,
                'evidence_count' => $count,
                'evidence'       => [
                    'unique_ips' => $uniqueIps,
                    'modules'    => array_keys($info['modules'] ?? []),
                ],
            ];
        }

        return $out;
    }

    /**
     * Insert or refresh a pending suggestion while preserving applied/dismissed decisions.
     *
     * @param array<string, mixed> $item Candidate attributes.
     *
     * @return string One of `created`, `updated`, or `skipped`.
     */
    protected static function upsertSuggestion(array $item): string
    {
        $fingerprint = WafuRuleSuggestion::makeFingerprint(
            (string) $item['type'],
            isset($item['module']) ? (string) $item['module'] : null,
            (string) $item['rule_value']
        );

        $existing = WafuRuleSuggestion::query()->where('fingerprint', $fingerprint)->first();
        if ($existing !== null) {
            if ($existing->status !== WafuRuleSuggestion::STATUS_PENDING) {
                return 'skipped';
            }

            $existing->update([
                'severity'       => $item['severity'],
                'confidence'     => $item['confidence'],
                'title'          => $item['title'],
                'rationale'      => $item['rationale'],
                'evidence_count' => $item['evidence_count'],
                'evidence'       => $item['evidence'],
            ]);

            return 'updated';
        }

        WafuRuleSuggestion::query()->create([
            'fingerprint'    => $fingerprint,
            'type'           => $item['type'],
            'module'         => $item['module'] ?? null,
            'severity'       => $item['severity'],
            'confidence'     => $item['confidence'],
            'status'         => WafuRuleSuggestion::STATUS_PENDING,
            'title'          => $item['title'],
            'rationale'      => $item['rationale'],
            'target_key'     => $item['target_key'] ?? null,
            'rule_value'     => $item['rule_value'],
            'evidence_count' => $item['evidence_count'] ?? 0,
            'evidence'       => $item['evidence'] ?? [],
        ]);

        return 'created';
    }

    /**
     * Check whether a WAFU table exists on the configured connection.
     *
     * @param string $defaultTable Default table name.
     *
     * @return bool
     */
    protected static function tableExists(string $defaultTable): bool
    {
        $configKey = match ($defaultTable) {
            'wafu_events'           => 'events_table',
            'wafu_journals'         => 'journals_table',
            'wafu_blocks'           => 'blocks_table',
            'wafu_settings'         => 'settings_table',
            'wafu_rule_suggestions' => 'rule_suggestions_table',
            default                 => $defaultTable . '_table',
        };

        return WafuService::tableExists($configKey, $defaultTable);
    }
}
