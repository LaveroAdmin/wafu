<?php

namespace LaveroAdmin\Admin\Wafu\Services;

use Illuminate\Support\Collection;
use Illuminate\Support\Facades\Cache;
use LaveroAdmin\Admin\Wafu\Models\WafuBlock;
use LaveroAdmin\Admin\Wafu\Models\WafuEvent;
use LaveroAdmin\Admin\Wafu\Models\WafuJournal;
use LaveroAdmin\Admin\Wafu\Models\WafuRuleSuggestion;

/**
 * Offline threat intelligence and risk-scoring engine built on WAFU events and journals.
 */
class WafuThreatIntelService
{
    /**
     * Severity weights per WAF module for deterministic risk scoring.
     *
     * @var array<string, int>
     */
    protected const MODULE_WEIGHTS = [
        'rce'              => 35,
        'sql_injection'    => 30,
        'lfi'              => 28,
        'path_traversal'   => 24,
        'xss'              => 20,
        'uri_rules'        => 16,
        'method_allowlist' => 14,
        'bad_bots'         => 14,
        'not_found_abuse'  => 12,
        'rate_limit'       => 10,
        'ip_blocklist'     => 8,
        'access_log'       => 4,
    ];

    /**
     * Critical modules used for posture checks and pre-exploit detection.
     *
     * @var array<int, string>
     */
    public const CRITICAL_MODULES = [
        'sql_injection',
        'xss',
        'rce',
        'lfi',
        'path_traversal',
        'uri_rules',
    ];

    /**
     * Reconnaissance modules whose hits often precede exploit attempts.
     *
     * @var array<int, string>
     */
    protected const RECON_MODULES = [
        'not_found_abuse',
        'bad_bots',
        'uri_rules',
    ];

    /**
     * Known offensive scanner markers matched against User-Agent strings.
     *
     * @var array<int, string>
     */
    protected const SCANNER_MARKERS = [
        'sqlmap',
        'nikto',
        'nmap',
        'masscan',
        'gobuster',
        'dirbuster',
        'ffuf',
        'nuclei',
        'acunetix',
        'nessus',
        'openvas',
        'wpscan',
        'zgrab',
        'shodan',
        'censys',
        'burpsuite',
        'arachni',
        'wfuzz',
        'hydra',
        'metasploit',
    ];

    /**
     * Known scripting client markers matched against User-Agent strings.
     *
     * @var array<int, string>
     */
    protected const SCRIPT_MARKERS = [
        'curl/',
        'wget/',
        'python-requests',
        'python-urllib',
        'aiohttp',
        'httpx',
        'go-http-client',
        'libwww-perl',
        'okhttp',
        'scrapy',
        'scraper',
        'research',
        'phantomjs',
        'headlesschrome',
        'bytespider',
        'petalbot',
        'ahrefsbot',
        'semrushbot',
        'mj12bot',
        'dotbot',
        'barkrowler',
    ];

    /**
     * Build a complete investigation dossier for a WafuBlock record.
     *
     * @param WafuBlock $block Block rule to analyze.
     *
     * @return array<string, mixed>
     */
    public static function getBlockDossier(WafuBlock $block): array
    {
        $target = trim((string) $block->ip);
        $isCidr = str_contains($target, '/');
        $events = static::loadEventsForTarget($target, $isCidr, 500);
        $journals = static::loadJournalsForTarget($target, $isCidr, 250);

        $totalEvents = $events->count();
        $blockedCount = $events->where('blocked', true)->count();
        $reportCount = $totalEvents - $blockedCount;
        $journalCount = $journals->count();

        $modulesMap = [];
        $methodsMap = [];
        $statusesMap = [];
        $urisMap = [];
        $userAgentsMap = [];
        $reasonsMap = [];
        $firstSeen = null;
        $lastSeen = null;
        $uniqueIps = [];

        foreach ($events as $event) {
            $ip = (string) $event->ip;
            if ($ip !== '') {
                $uniqueIps[$ip] = true;
            }

            $module = (string) ($event->module ?: 'unknown');
            $modulesMap[$module] = ($modulesMap[$module] ?? 0) + 1;

            $method = strtoupper((string) ($event->method ?: 'GET'));
            $methodsMap[$method] = ($methodsMap[$method] ?? 0) + 1;

            $status = (int) ($event->status_code ?? 0);
            if ($status > 0) {
                $statusesMap[$status] = ($statusesMap[$status] ?? 0) + 1;
            }

            $path = static::extractPath((string) $event->uri);
            $urisMap[$path] = ($urisMap[$path] ?? 0) + 1;

            $ua = trim((string) ($event->user_agent ?? ''));
            $uaKey = $ua !== '' ? mb_substr($ua, 0, 220) : '(empty)';
            $userAgentsMap[$uaKey] = ($userAgentsMap[$uaKey] ?? 0) + 1;

            $reason = trim((string) ($event->reason ?? ''));
            if ($reason !== '') {
                $reasonsMap[$reason] = ($reasonsMap[$reason] ?? 0) + 1;
            }

            $ts = $event->created_at;
            if ($ts !== null) {
                if ($firstSeen === null || $ts->lt($firstSeen)) {
                    $firstSeen = $ts;
                }
                if ($lastSeen === null || $ts->gt($lastSeen)) {
                    $lastSeen = $ts;
                }
            }
        }

        arsort($modulesMap);
        arsort($methodsMap);
        arsort($statusesMap);
        arsort($urisMap);
        arsort($userAgentsMap);
        arsort($reasonsMap);

        $vectors = [];
        foreach ($modulesMap as $module => $count) {
            $vectors[] = [
                'module'  => $module,
                'count'   => $count,
                'percent' => $totalEvents > 0 ? round(($count / $totalEvents) * 100, 1) : 0.0,
                'weight'  => self::MODULE_WEIGHTS[$module] ?? 10,
            ];
        }

        $topUris = [];
        foreach (array_slice($urisMap, 0, 12, true) as $uri => $count) {
            $topUris[] = [
                'uri'     => $uri,
                'count'   => $count,
                'percent' => $totalEvents > 0 ? round(($count / $totalEvents) * 100, 1) : 0.0,
            ];
        }

        $userAgents = [];
        foreach (array_slice($userAgentsMap, 0, 8, true) as $ua => $count) {
            $rawUa = $ua === '(empty)' ? '' : $ua;
            $classification = static::classifyUserAgent($rawUa);
            $userAgents[] = [
                'value'          => $ua,
                'count'          => $count,
                'classification' => $classification,
                'block_token'    => static::extractUaBlockToken($rawUa, $classification),
            ];
        }

        $subnet = $isCidr ? $target : static::subnetForIp($target);
        $subnetNeighbors = $subnet !== null ? static::loadSubnetNeighbors($subnet, $target, 15) : [];

        $hasPreExploit = static::hasReconToExploitSequence($events);
        $risk = static::calculateRiskScore(
            modulesMap: $modulesMap,
            totalEvents: $totalEvents,
            journalCount: $journalCount,
            userAgents: $userAgents,
            neighborCount: count($subnetNeighbors),
            hasPreExploitSequence: $hasPreExploit
        );

        $isAutoBlock = str_starts_with((string) $block->reason, 'Auto-blocked:');
        $durationText = static::formatDuration($block->blocked_at, $block->unblocked_at);
        $activeSpan = static::formatDuration($firstSeen, $lastSeen);
        $activityBuckets = static::buildActivityBuckets($events, $firstSeen, $lastSeen);
        $peakBurst5m = static::detectFiveMinuteBurst($events->all());

        $postBlockEvents = 0;
        if ($block->blocked_at !== null) {
            $blockedTs = $block->blocked_at->getTimestamp();
            foreach ($events as $event) {
                if ($event->created_at !== null && $event->created_at->getTimestamp() > $blockedTs) {
                    $postBlockEvents++;
                }
            }
        }

        $eventsExact = $totalEvents;
        $journalsExact = $journalCount;
        if (!$isCidr) {
            if (static::eventsTableExists()) {
                $eventsExact = max($totalEvents, (int) WafuEvent::query()->where('ip', $target)->count());
            }
            if (static::journalsTableExists()) {
                $journalsExact = max($journalCount, (int) WafuJournal::query()->where('ip', $target)->count());
            }
        }

        $network = static::buildNetworkInfo($block, $target, $isCidr, $subnet);
        $verdict = static::buildVerdict($events, $modulesMap, $userAgents, $hasPreExploit, $peakBurst5m);
        $evidenceSamples = static::loadEvidenceSamples($events);

        $exportReport = [
            'generated_at' => now()->toIso8601String(),
            'block_id'     => (int) $block->id,
            'target'       => $target,
            'is_blocked'   => (bool) $block->is_blocked,
            'reason'       => (string) ($block->reason ?? ''),
            'blocked_at'   => $block->blocked_at?->toIso8601String(),
            'unblocked_at' => $block->unblocked_at?->toIso8601String(),
            'duration'     => $durationText,
            'verdict'      => $verdict['key'],
            'risk'         => [
                'score'   => $risk['score'],
                'level'   => $risk['level'],
                'factors' => $risk['factors'],
            ],
            'network'      => [
                'ip_version' => $network['ip_version'],
                'scope'      => $network['scope'],
                'subnet'     => $subnet,
                'cidr_hosts' => $network['cidr_hosts'],
            ],
            'totals'       => [
                'events'          => $eventsExact,
                'events_sampled'  => $totalEvents,
                'blocked'         => $blockedCount,
                'report'          => $reportCount,
                'post_block'      => $postBlockEvents,
                'journals'        => $journalsExact,
                'unique_uris'     => count($urisMap),
                'unique_modules'  => count($modulesMap),
                'unique_ips'      => count($uniqueIps),
                'peak_burst_5m'   => $peakBurst5m,
            ],
            'vectors'          => $vectors,
            'top_uris'         => $topUris,
            'user_agents'      => array_map(static fn (array $item): array => [
                'value' => $item['value'],
                'count' => $item['count'],
                'type'  => $item['classification']['type'] ?? 'unknown',
            ], $userAgents),
            'subnet_neighbors' => array_map(static fn (array $n): array => [
                'ip'         => $n['ip'],
                'events'     => $n['events_count'],
                'is_blocked' => $n['is_blocked'],
            ], $subnetNeighbors),
        ];

        return [
            'target'           => $target,
            'is_cidr'          => $isCidr,
            'is_auto_block'    => $isAutoBlock,
            'is_public'        => !$isCidr && static::isPublicIp($target),
            'subnet'           => $subnet,
            'subnet_is_public' => $subnet !== null && static::isPublicCidr($subnet),
            'duration'         => $durationText,
            'active_span'      => $activeSpan,
            'peak_burst_5m'    => $peakBurst5m,
            'post_block_events' => $postBlockEvents,
            'network'          => $network,
            'verdict'          => $verdict,
            'risk'             => $risk,
            'totals'           => [
                'events'         => $eventsExact,
                'events_sampled' => $totalEvents,
                'blocked'        => $blockedCount,
                'report'         => $reportCount,
                'journals'       => $journalsExact,
                'journals_sampled' => $journalCount,
                'unique_uris'    => count($urisMap),
                'unique_modules' => count($modulesMap),
                'unique_ips'     => count($uniqueIps),
            ],
            'first_seen'       => $firstSeen,
            'last_seen'        => $lastSeen,
            'activity_buckets' => $activityBuckets,
            'vectors'          => $vectors,
            'methods'          => $methodsMap,
            'statuses'         => $statusesMap,
            'top_uris'         => $topUris,
            'user_agents'      => $userAgents,
            'top_reasons'      => array_slice($reasonsMap, 0, 8, true),
            'subnet_neighbors' => $subnetNeighbors,
            'evidence_samples' => $evidenceSamples,
            'export_report'    => $exportReport,
            'events'           => $events->take(50)->values(),
            'journals'         => $journals->take(50)->values(),
        ];
    }

    /**
     * Compute site-wide security posture, attack vectors, hotspots, and predictive alerts.
     *
     * @param int $days Lookback window in days.
     *
     * @return array<string, mixed>
     */
    public static function getSecurityPosture(int $days = 7): array
    {
        $days = max(1, min(90, $days));
        $cacheKey = 'wafu_posture:' . $days . ':v' . WafuService::postureCacheVersion();

        try {
            $cached = Cache::remember($cacheKey, 60, static fn (): array => static::computeSecurityPosture($days));
            if (is_array($cached)) {
                return $cached;
            }
        } catch (\Throwable) {
        }

        return static::computeSecurityPosture($days);
    }

    /**
     * Compute fresh security posture metrics without reading the cache.
     *
     * @param int $days Lookback window in days.
     *
     * @return array<string, mixed>
     */
    protected static function computeSecurityPosture(int $days): array
    {
        $since = now()->subDays($days);
        $hasEventsTable = static::eventsTableExists();

        $totalEventsExact = 0;
        $blockedEventsExact = 0;
        $uniqueIpsExact = 0;

        if ($hasEventsTable) {
            $agg = WafuEvent::query()
                ->where('created_at', '>=', $since)
                ->selectRaw('COUNT(*) as total_events, SUM(CASE WHEN blocked = 1 THEN 1 ELSE 0 END) as blocked_events, COUNT(DISTINCT ip) as unique_ips')
                ->first();
            if ($agg !== null) {
                $totalEventsExact = (int) ($agg->total_events ?? 0);
                $blockedEventsExact = (int) ($agg->blocked_events ?? 0);
                $uniqueIpsExact = (int) ($agg->unique_ips ?? 0);
            }
        }

        $events = $hasEventsTable
            ? WafuEvent::query()
                ->select(['id', 'ip', 'uri', 'module', 'blocked', 'user_agent', 'created_at'])
                ->where('created_at', '>=', $since)
                ->orderBy('id', 'desc')
                ->limit(3000)
                ->get()
            : collect();

        $sampleCount = $events->count();
        $totalEvents = max($totalEventsExact, $sampleCount);
        $blockedEvents = $hasEventsTable ? $blockedEventsExact : $events->where('blocked', true)->count();
        $reportEvents = max(0, $totalEvents - $blockedEvents);

        $timelineMap = static::initTimelineBuckets($days);
        $moduleCounts = [];
        $uriCounts = [];
        $uriIps = [];
        $uriModules = [];
        $ipEvents = [];
        $subnetIps = [];

        foreach ($events as $event) {
            $module = (string) ($event->module ?: 'unknown');
            $moduleCounts[$module] = ($moduleCounts[$module] ?? 0) + 1;

            $path = static::extractPath((string) $event->uri);
            $uriCounts[$path] = ($uriCounts[$path] ?? 0) + 1;
            $uriIps[$path][(string) $event->ip] = true;
            $uriModules[$path][$module] = ($uriModules[$path][$module] ?? 0) + 1;

            $ts = $event->created_at;
            if ($ts !== null) {
                $bucketKey = $days === 1 ? $ts->format('Y-m-d H:00') : $ts->format('Y-m-d');
                if (isset($timelineMap[$bucketKey])) {
                    $timelineMap[$bucketKey]['count']++;
                }
            }

            $ip = (string) $event->ip;
            if ($ip !== '') {
                $ipEvents[$ip][] = $event;
                $subnet = static::subnetForIp($ip);
                if ($subnet !== null && static::isPublicCidr($subnet)) {
                    $subnetIps[$subnet][$ip] = true;
                }
            }
        }

        $timeline = static::finalizeTimelineBuckets($timelineMap);

        arsort($moduleCounts);
        arsort($uriCounts);

        $vectors = [];
        foreach ($moduleCounts as $module => $count) {
            $vectors[] = [
                'module'  => $module,
                'count'   => $count,
                'percent' => $sampleCount > 0 ? round(($count / $sampleCount) * 100, 1) : 0.0,
            ];
        }

        $hotspots = [];
        foreach (array_slice($uriCounts, 0, 10, true) as $path => $count) {
            $mods = $uriModules[$path] ?? [];
            arsort($mods);
            $primaryModule = array_key_first($mods) ?: 'unknown';

            $hotspots[] = [
                'uri'            => $path,
                'count'          => $count,
                'unique_ips'     => count($uriIps[$path] ?? []),
                'primary_module' => $primaryModule,
            ];
        }

        $activeAttackers = [];
        $predictiveAlerts = [];

        foreach ($ipEvents as $ip => $list) {
            $isBlocked = WafuBlock::isBlocked($ip);
            $isWhitelisted = WafuService::isIpWhitelisted($ip);
            $mods = [];
            $uas = [];

            foreach ($list as $ev) {
                $mod = (string) ($ev->module ?: 'unknown');
                $mods[$mod] = ($mods[$mod] ?? 0) + 1;
                $ua = trim((string) ($ev->user_agent ?? ''));
                if ($ua !== '') {
                    $uas[$ua] = ($uas[$ua] ?? 0) + 1;
                }
            }

            $uaList = [];
            foreach ($uas as $ua => $cnt) {
                $uaList[] = [
                    'value'          => $ua,
                    'count'          => $cnt,
                    'classification' => static::classifyUserAgent($ua),
                ];
            }

            $collection = collect($list);
            $hasChain = static::hasReconToExploitSequence($collection);
            $risk = static::calculateRiskScore($mods, count($list), 0, $uaList, 0, $hasChain);

            if (!$isBlocked && !$isWhitelisted) {
                $activeAttackers[] = [
                    'ip'             => $ip,
                    'events'         => count($list),
                    'modules'        => array_keys($mods),
                    'risk_score'     => $risk['score'],
                    'risk_level'     => $risk['level'],
                    'is_public'      => static::isPublicIp($ip),
                    'subnet'         => static::subnetForIp($ip),
                    'has_pre_exploit' => $hasChain,
                ];

                if ($hasChain) {
                    $predictiveAlerts[] = [
                        'type'       => 'recon_to_exploit',
                        'severity'   => 'critical',
                        'target'     => $ip,
                        'count'      => count($list),
                        'modules'    => array_keys($mods),
                        'risk_score' => $risk['score'],
                    ];
                }

                $burstCount = static::detectFiveMinuteBurst($list);
                if ($burstCount >= 10) {
                    $predictiveAlerts[] = [
                        'type'       => 'burst_attack',
                        'severity'   => 'high',
                        'target'     => $ip,
                        'count'      => $burstCount,
                        'modules'    => array_keys($mods),
                        'risk_score' => max(65, $risk['score']),
                    ];
                }
            }
        }

        usort($activeAttackers, static fn (array $a, array $b) => $b['risk_score'] <=> $a['risk_score'] ?: $b['events'] <=> $a['events']);
        $activeAttackers = array_slice($activeAttackers, 0, 10);

        foreach ($subnetIps as $subnet => $ipsMap) {
            $distinctIps = count($ipsMap);
            if ($distinctIps >= 3 && !WafuBlock::isBlocked($subnet)) {
                $predictiveAlerts[] = [
                    'type'       => 'subnet_wave',
                    'severity'   => $distinctIps >= 5 ? 'critical' : 'high',
                    'target'     => $subnet,
                    'count'      => $distinctIps,
                    'modules'    => [],
                    'risk_score' => min(100, 55 + $distinctIps * 7),
                ];
            }
        }

        usort($predictiveAlerts, static fn (array $a, array $b) => $b['risk_score'] <=> $a['risk_score']);
        $predictiveAlerts = array_slice($predictiveAlerts, 0, 10);

        $activeBlocksCount = static::blocksTableExists()
            ? WafuBlock::query()->where('is_blocked', true)->count()
            : 0;

        $pendingCounts = static::suggestionsTableExists()
            ? WafuRuleSuggestion::query()
                ->where('status', WafuRuleSuggestion::STATUS_PENDING)
                ->selectRaw("COUNT(*) as total, SUM(CASE WHEN severity = 'critical' THEN 1 ELSE 0 END) as critical_total")
                ->first()
            : null;

        $pendingSuggestionsCount = $pendingCounts ? (int) ($pendingCounts->total ?? 0) : 0;
        $criticalPendingCount = $pendingCounts ? (int) ($pendingCounts->critical_total ?? 0) : 0;

        $posture = static::calculatePostureScore($criticalPendingCount, count($predictiveAlerts));

        return [
            'days'              => $days,
            'posture'           => $posture,
            'totals'            => [
                'events'              => $totalEvents,
                'blocked'             => $blockedEvents,
                'report'              => $reportEvents,
                'unique_ips'          => max($uniqueIpsExact, count($ipEvents)),
                'active_blocks'       => $activeBlocksCount,
                'pending_suggestions' => $pendingSuggestionsCount,
            ],
            'timeline'          => $timeline,
            'vectors'           => $vectors,
            'hotspots'          => $hotspots,
            'active_attackers'  => $activeAttackers,
            'predictive_alerts' => $predictiveAlerts,
        ];
    }

    /**
     * Initialize contiguous hourly or daily buckets for the posture activity timeline.
     *
     * @param int $days Lookback window in days.
     *
     * @return array<string, array{label: string, count: int}>
     */
    protected static function initTimelineBuckets(int $days): array
    {
        $buckets = [];
        $now = now();

        if ($days === 1) {
            for ($i = 23; $i >= 0; $i--) {
                $dt = $now->copy()->subHours($i);
                $buckets[$dt->format('Y-m-d H:00')] = [
                    'label' => $dt->format('H:00'),
                    'count' => 0,
                ];
            }

            return $buckets;
        }

        for ($i = $days - 1; $i >= 0; $i--) {
            $dt = $now->copy()->subDays($i);
            $buckets[$dt->format('Y-m-d')] = [
                'label' => $dt->format('m-d'),
                'count' => 0,
            ];
        }

        return $buckets;
    }

    /**
     * Convert keyed timeline buckets into a percentage-scaled list.
     *
     * @param array<string, array{label: string, count: int}> $map Bucket map.
     *
     * @return array<int, array{label: string, count: int, percent: float}>
     */
    protected static function finalizeTimelineBuckets(array $map): array
    {
        $max = 0;
        foreach ($map as $bucket) {
            if ($bucket['count'] > $max) {
                $max = $bucket['count'];
            }
        }

        $out = [];
        foreach ($map as $bucket) {
            $out[] = [
                'label'   => $bucket['label'],
                'count'   => $bucket['count'],
                'percent' => $max > 0 ? round(($bucket['count'] / $max) * 100, 1) : 0.0,
            ];
        }

        return $out;
    }

    /**
     * Compute up to 12 activity buckets spanning an attacker's observed timeline.
     *
     * @param Collection<int, WafuEvent> $events    Target events.
     * @param \DateTimeInterface|null    $firstSeen Earliest timestamp.
     * @param \DateTimeInterface|null    $lastSeen  Latest timestamp.
     *
     * @return array<int, array{label: string, count: int, percent: float}>
     */
    protected static function buildActivityBuckets(Collection $events, ?\DateTimeInterface $firstSeen, ?\DateTimeInterface $lastSeen): array
    {
        if ($events->isEmpty() || $firstSeen === null || $lastSeen === null) {
            return [];
        }

        $start = $firstSeen->getTimestamp();
        $end = $lastSeen->getTimestamp();
        $span = max(1, $end - $start);
        $bucketCount = min(12, max(1, $events->count()));

        if ($span <= 60) {
            return [[
                'label'   => $firstSeen->format('H:i'),
                'count'   => $events->count(),
                'percent' => 100.0,
            ]];
        }

        $buckets = [];
        $step = $span / $bucketCount;
        $labelFormat = $span > 86400 * 2 ? 'm-d' : 'H:i';

        for ($i = 0; $i < $bucketCount; $i++) {
            $ts = (int) round($start + ($i * $step));
            $buckets[$i] = [
                'label' => date($labelFormat, $ts),
                'count' => 0,
            ];
        }

        foreach ($events as $event) {
            if ($event->created_at === null) {
                continue;
            }
            $offset = $event->created_at->getTimestamp() - $start;
            $idx = (int) min($bucketCount - 1, max(0, floor($offset / $step)));
            $buckets[$idx]['count']++;
        }

        return static::finalizeTimelineBuckets($buckets);
    }

    /**
     * Find the maximum number of events generated by an IP within any 5-minute window.
     *
     * @param array<int, WafuEvent> $events Events for a single IP or CIDR target.
     *
     * @return int
     */
    protected static function detectFiveMinuteBurst(array $events): int
    {
        $timestamps = [];
        foreach ($events as $event) {
            if ($event->created_at !== null) {
                $timestamps[] = $event->created_at->getTimestamp();
            }
        }

        if (empty($timestamps)) {
            return 0;
        }

        sort($timestamps);
        $maxInWindow = 0;
        $left = 0;
        $total = count($timestamps);

        for ($right = 0; $right < $total; $right++) {
            while (($timestamps[$right] - $timestamps[$left]) > 300) {
                $left++;
            }
            $windowSize = $right - $left + 1;
            if ($windowSize > $maxInWindow) {
                $maxInWindow = $windowSize;
            }
        }

        return $maxInWindow;
    }

    /**
     * Extract a blockable product token from a User-Agent string (including unknown scrapers).
     *
     * @param string                                                                     $ua             Raw User-Agent header value.
     * @param array{type: string, label_key: string, badge: string, marker: string|null} $classification Classification metadata.
     *
     * @return string|null
     */
    protected static function extractUaBlockToken(string $ua, array $classification): ?string
    {
        $type = $classification['type'] ?? 'unknown';
        if (in_array($type, ['browser', 'empty'], true)) {
            return null;
        }

        $marker = $classification['marker'] ?? null;
        if (is_string($marker) && $marker !== '' && $type !== 'bot') {
            return $marker;
        }

        $trimmed = trim($ua);
        if ($trimmed === '') {
            return null;
        }

        if (preg_match('/^([A-Za-z0-9._-]{3,60})(?:\/|\s|\(|$)/', $trimmed, $matches) === 1) {
            $token = $matches[1];
            if (strtolower($token) !== 'mozilla') {
                return $token;
            }
        }

        return null;
    }

    /**
     * Build network metadata and overlapping block rule references for a dossier target.
     *
     * @param WafuBlock   $block  Block record.
     * @param string      $target IP or CIDR string.
     * @param bool        $isCidr Whether target is CIDR notation.
     * @param string|null $subnet Containing subnet CIDR.
     *
     * @return array{ip_version: string, scope: string, cidr_hosts: string|null, overlapping_blocks: array<int, array{id: int, ip: string, is_blocked: bool}>}
     */
    protected static function buildNetworkInfo(WafuBlock $block, string $target, bool $isCidr, ?string $subnet): array
    {
        $addr = $isCidr ? explode('/', $target, 2)[0] : $target;
        $ipVersion = 'Unknown';
        if (filter_var($addr, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
            $ipVersion = 'IPv4';
        } elseif (filter_var($addr, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false) {
            $ipVersion = 'IPv6';
        }

        $scope = ($isCidr ? static::isPublicCidr($target) : static::isPublicIp($target)) ? 'public' : 'private';

        $cidrHosts = null;
        if ($isCidr) {
            [, $bitsRaw] = explode('/', $target, 2);
            $bits = (int) trim($bitsRaw);
            if ($ipVersion === 'IPv4' && $bits >= 0 && $bits <= 32) {
                $cidrHosts = number_format((float) pow(2, 32 - $bits));
            } elseif ($ipVersion === 'IPv6' && $bits >= 0 && $bits <= 128) {
                $cidrHosts = '/' . $bits;
            }
        }

        $overlapping = [];
        if (static::blocksTableExists()) {
            if (!$isCidr) {
                $cidrs = WafuBlock::query()
                    ->select(['id', 'ip', 'is_blocked'])
                    ->where('id', '!=', $block->id)
                    ->where('ip', 'like', '%/%')
                    ->limit(200)
                    ->get();

                foreach ($cidrs as $row) {
                    if (WafuBlock::ipMatchesCidr($target, (string) $row->ip)) {
                        $overlapping[] = [
                            'id'         => (int) $row->id,
                            'ip'         => (string) $row->ip,
                            'is_blocked' => (bool) $row->is_blocked,
                        ];
                    }
                    if (count($overlapping) >= 10) {
                        break;
                    }
                }
            } else {
                $query = WafuBlock::query()
                    ->select(['id', 'ip', 'is_blocked'])
                    ->where('id', '!=', $block->id)
                    ->where('ip', 'not like', '%/%');

                $prefix = static::sqlPrefixForCidr($target);
                if ($prefix !== null) {
                    $query->where('ip', 'like', $prefix . '%');
                }

                foreach ($query->limit(100)->get() as $row) {
                    if (WafuBlock::ipMatchesCidr((string) $row->ip, $target)) {
                        $overlapping[] = [
                            'id'         => (int) $row->id,
                            'ip'         => (string) $row->ip,
                            'is_blocked' => (bool) $row->is_blocked,
                        ];
                    }
                    if (count($overlapping) >= 10) {
                        break;
                    }
                }
            }
        }

        return [
            'ip_version'         => $ipVersion,
            'scope'              => $scope,
            'cidr_hosts'         => $cidrHosts,
            'overlapping_blocks' => $overlapping,
        ];
    }

    /**
     * Determine the attacker archetype and semantic badge for the dossier verdict strip.
     *
     * @param Collection<int, WafuEvent>       $events       Sampled events.
     * @param array<string, int>               $modulesMap   Module hit counts (sorted desc).
     * @param array<int, array<string, mixed>> $userAgents   Classified User-Agents.
     * @param bool                             $hasPreExploit Whether recon preceded exploit attempts.
     * @param int                              $peakBurst5m  Peak events in any 5-minute window.
     *
     * @return array{key: string, badge: string}
     */
    protected static function buildVerdict(
        Collection $events,
        array $modulesMap,
        array $userAgents,
        bool $hasPreExploit,
        int $peakBurst5m
    ): array {
        if ($events->isEmpty()) {
            return ['key' => 'preventive', 'badge' => 'neutral'];
        }

        if ($hasPreExploit) {
            return ['key' => 'recon_exploit', 'badge' => 'danger'];
        }

        foreach (['rce', 'sql_injection', 'lfi', 'path_traversal', 'xss'] as $criticalMod) {
            if (isset($modulesMap[$criticalMod])) {
                return ['key' => 'exploit_attempt', 'badge' => 'danger'];
            }
        }

        foreach ($userAgents as $ua) {
            if (($ua['classification']['type'] ?? '') === 'scanner') {
                return ['key' => 'scanner', 'badge' => 'warning'];
            }
        }

        $primaryMod = array_key_first($modulesMap) ?? '';
        if (in_array($primaryMod, ['not_found_abuse', 'uri_rules'], true)) {
            return ['key' => 'scanner_404', 'badge' => 'warning'];
        }

        if ($primaryMod === 'rate_limit' || $peakBurst5m >= 10) {
            return ['key' => 'flood', 'badge' => 'warning'];
        }

        return ['key' => 'suspicious', 'badge' => 'info'];
    }

    /**
     * Load sanitized payload evidence for up to 5 trigger events (preferring non-blocklist hits).
     *
     * @param Collection<int, WafuEvent> $events Sampled target events.
     *
     * @return array<int, array<string, mixed>>
     */
    protected static function loadEvidenceSamples(Collection $events): array
    {
        if ($events->isEmpty() || !static::eventsTableExists()) {
            return [];
        }

        $triggerIds = $events
            ->where('module', '!=', 'ip_blocklist')
            ->take(5)
            ->pluck('id')
            ->all();

        if (empty($triggerIds)) {
            $triggerIds = $events->take(3)->pluck('id')->all();
        }

        if (empty($triggerIds)) {
            return [];
        }

        $rows = WafuEvent::query()
            ->select(['id', 'ip', 'method', 'uri', 'module', 'reason', 'status_code', 'user_agent', 'payload', 'created_at'])
            ->whereIn('id', $triggerIds)
            ->orderByDesc('id')
            ->get();

        $samples = [];
        foreach ($rows as $row) {
            $payload = is_array($row->payload) ? $row->payload : [];
            $matchedRule = null;
            if (is_array($payload['match'] ?? null)) {
                $match = $payload['match'];
                $parts = array_filter([
                    is_string($match['pattern'] ?? null) ? $match['pattern'] : null,
                    is_string($match['field'] ?? null) ? $match['field'] : null,
                    is_string($match['target'] ?? null) ? $match['target'] : null,
                    is_string($match['rule'] ?? null) ? $match['rule'] : null,
                ]);
                if (!empty($parts)) {
                    $matchedRule = implode(' · ', $parts);
                }
            }

            $json = !empty($payload)
                ? (string) json_encode($payload, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE)
                : '';

            if (mb_strlen($json) > 6000) {
                $json = mb_substr($json, 0, 6000) . "\n... (truncated)";
            }

            $samples[] = [
                'id'           => (int) $row->id,
                'time'         => $row->created_at ? $row->created_at->format('Y-m-d H:i:s') : '',
                'ip'           => (string) $row->ip,
                'method'       => (string) $row->method,
                'uri'          => (string) $row->uri,
                'module'       => (string) $row->module,
                'reason'       => (string) ($row->reason ?? ''),
                'status_code'  => (int) ($row->status_code ?? 0),
                'matched_rule' => $matchedRule,
                'payload_json' => $json,
            ];
        }

        return $samples;
    }

    /**
     * Classify a User-Agent string strictly offline.
     *
     * @param string $ua Raw User-Agent header value.
     *
     * @return array{type: string, label_key: string, badge: string, marker: string|null}
     */
    public static function classifyUserAgent(string $ua): array
    {
        $lower = strtolower(trim($ua));
        if ($lower === '') {
            return ['type' => 'empty', 'label_key' => 'ua_empty', 'badge' => 'warning', 'marker' => null];
        }

        foreach (self::SCANNER_MARKERS as $marker) {
            if (str_contains($lower, $marker)) {
                return ['type' => 'scanner', 'label_key' => 'ua_scanner', 'badge' => 'danger', 'marker' => $marker];
            }
        }

        foreach (self::SCRIPT_MARKERS as $marker) {
            if (str_contains($lower, $marker)) {
                return ['type' => 'script', 'label_key' => 'ua_script', 'badge' => 'warning', 'marker' => rtrim($marker, '/')];
            }
        }

        if (str_contains($lower, 'bot') || str_contains($lower, 'crawler') || str_contains($lower, 'spider')) {
            return ['type' => 'bot', 'label_key' => 'ua_bot', 'badge' => 'info', 'marker' => 'bot'];
        }

        if (str_contains($lower, 'mozilla/') && (str_contains($lower, 'chrome/') || str_contains($lower, 'firefox/') || str_contains($lower, 'safari/'))) {
            return ['type' => 'browser', 'label_key' => 'ua_browser', 'badge' => 'secondary', 'marker' => null];
        }

        return ['type' => 'unknown', 'label_key' => 'ua_unknown', 'badge' => 'secondary', 'marker' => null];
    }

    /**
     * Compute the /24 (IPv4) or /64 (IPv6) CIDR subnet containing an IP address.
     *
     * @param string $ip IP address.
     *
     * @return string|null
     */
    public static function subnetForIp(string $ip): ?string
    {
        $ip = trim($ip);
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
            $parts = explode('.', $ip);
            if (count($parts) === 4) {
                return "{$parts[0]}.{$parts[1]}.{$parts[2]}.0/24";
            }
        }

        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false) {
            $binary = @inet_pton($ip);
            if ($binary !== false && strlen($binary) === 16) {
                $prefix = substr($binary, 0, 8) . str_repeat("\0", 8);
                $network = @inet_ntop($prefix);
                if (is_string($network)) {
                    return $network . '/64';
                }
            }
        }

        return null;
    }

    /**
     * Check whether an IP is publicly routable (not private or reserved).
     *
     * @param string $ip IP address.
     *
     * @return bool
     */
    public static function isPublicIp(string $ip): bool
    {
        return filter_var(
            trim($ip),
            FILTER_VALIDATE_IP,
            FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE
        ) !== false;
    }

    /**
     * Check whether the network address of a CIDR is publicly routable.
     *
     * @param string $cidr CIDR notation.
     *
     * @return bool
     */
    public static function isPublicCidr(string $cidr): bool
    {
        if (!str_contains($cidr, '/')) {
            return static::isPublicIp($cidr);
        }

        [$network] = explode('/', $cidr, 2);

        return static::isPublicIp($network);
    }

    /**
     * Extract normalized URI path without scheme, host, or query string.
     *
     * @param string $uri Full URL or relative URI.
     *
     * @return string
     */
    public static function extractPath(string $uri): string
    {
        $path = parse_url($uri, PHP_URL_PATH);
        if (!is_string($path) || $path === '') {
            return '/';
        }

        return '/' . ltrim($path, '/');
    }

    /**
     * Calculate an explainable Risk Score (0-100) for an IP or CIDR block.
     *
     * @param array<string, int>               $modulesMap            Module hit counts.
     * @param int                              $totalEvents           Total event count.
     * @param int                              $journalCount          Follow-up journal entries.
     * @param array<int, array<string, mixed>> $userAgents            Classified user agents.
     * @param int                              $neighborCount         Other attacking IPs in the same subnet.
     * @param bool                             $hasPreExploitSequence Whether recon preceded exploit attempts.
     *
     * @return array{score: int, level: string, badge: string, factors: array<int, array<string, mixed>>}
     */
    protected static function calculateRiskScore(
        array $modulesMap,
        int $totalEvents,
        int $journalCount,
        array $userAgents,
        int $neighborCount,
        bool $hasPreExploitSequence
    ): array {
        $score = 0;
        $factors = [];

        $maxModuleWeight = 0;
        $maxModuleName = null;
        foreach (array_keys($modulesMap) as $module) {
            $weight = self::MODULE_WEIGHTS[$module] ?? 10;
            if ($weight > $maxModuleWeight) {
                $maxModuleWeight = $weight;
                $maxModuleName = $module;
            }
        }

        if ($maxModuleWeight > 0) {
            $score += $maxModuleWeight;
            $factors[] = ['key' => 'primary_vector', 'points' => $maxModuleWeight, 'detail' => $maxModuleName];
        }

        $moduleCount = count($modulesMap);
        if ($moduleCount >= 2) {
            $pts = min(20, ($moduleCount - 1) * 7);
            $score += $pts;
            $factors[] = ['key' => 'multi_vector', 'points' => $pts, 'detail' => (string) $moduleCount];
        }

        if ($totalEvents >= 3) {
            $pts = min(20, (int) floor(log($totalEvents, 2) * 5));
            $score += $pts;
            $factors[] = ['key' => 'event_volume', 'points' => $pts, 'detail' => (string) $totalEvents];
        }

        $hasScanner = false;
        $hasScript = false;
        foreach ($userAgents as $ua) {
            $type = $ua['classification']['type'] ?? '';
            if ($type === 'scanner') {
                $hasScanner = true;
                break;
            }
            if ($type === 'script') {
                $hasScript = true;
            }
        }

        if ($hasScanner) {
            $score += 18;
            $factors[] = ['key' => 'scanner_ua', 'points' => 18, 'detail' => 'scanner'];
        } elseif ($hasScript) {
            $score += 8;
            $factors[] = ['key' => 'script_ua', 'points' => 8, 'detail' => 'script'];
        }

        if ($hasPreExploitSequence) {
            $score += 15;
            $factors[] = ['key' => 'recon_to_exploit', 'points' => 15, 'detail' => 'chain'];
        }

        if ($neighborCount >= 2) {
            $pts = min(15, $neighborCount * 4);
            $score += $pts;
            $factors[] = ['key' => 'subnet_activity', 'points' => $pts, 'detail' => (string) $neighborCount];
        }

        if ($journalCount >= 5) {
            $pts = min(10, (int) floor($journalCount / 5) * 3);
            $score += $pts;
            $factors[] = ['key' => 'journal_activity', 'points' => $pts, 'detail' => (string) $journalCount];
        }

        $score = min(100, max(0, $score));
        if ($score >= 75) {
            $level = 'critical';
            $badge = 'danger';
        } elseif ($score >= 50) {
            $level = 'high';
            $badge = 'warning';
        } elseif ($score >= 25) {
            $level = 'medium';
            $badge = 'info';
        } else {
            $level = 'low';
            $badge = 'secondary';
        }

        return [
            'score'   => $score,
            'level'   => $level,
            'badge'   => $badge,
            'factors' => $factors,
        ];
    }

    /**
     * Calculate the overall site Security Posture Score (0-100).
     *
     * @param int $criticalPendingCount Open critical rule suggestions.
     * @param int $predictiveAlertCount Active pre-exploit or subnet wave alerts.
     *
     * @return array{score: int, level: string, badge: string, checks: array<int, array<string, mixed>>}
     */
    protected static function calculatePostureScore(int $criticalPendingCount, int $predictiveAlertCount): array
    {
        $score = 100;
        $checks = [];

        $enabled = WafuService::isEnabled();
        $checks[] = ['key' => 'waf_enabled', 'ok' => $enabled, 'impact' => $enabled ? 0 : -40];
        if (!$enabled) {
            $score -= 40;
        }

        $enforce = WafuService::getMode() === 'enforce';
        $checks[] = ['key' => 'enforce_mode', 'ok' => $enforce, 'impact' => $enforce ? 0 : -20];
        if (!$enforce) {
            $score -= 20;
        }

        $autoBlock = WafuService::isAutoBlockEnabled();
        $checks[] = ['key' => 'auto_block', 'ok' => $autoBlock, 'impact' => $autoBlock ? 0 : -8];
        if (!$autoBlock) {
            $score -= 8;
        }

        $disabledCritical = [];
        foreach (self::CRITICAL_MODULES as $mod) {
            if (!WafuService::isModuleEnabled($mod)) {
                $disabledCritical[] = $mod;
            }
        }
        $modulesOk = empty($disabledCritical);
        $modPenalty = min(25, count($disabledCritical) * 5);
        $checks[] = ['key' => 'critical_modules', 'ok' => $modulesOk, 'impact' => -$modPenalty, 'detail' => implode(', ', $disabledCritical)];
        $score -= $modPenalty;

        if ($criticalPendingCount > 0) {
            $penalty = min(15, $criticalPendingCount * 5);
            $score -= $penalty;
            $checks[] = ['key' => 'pending_critical', 'ok' => false, 'impact' => -$penalty, 'detail' => (string) $criticalPendingCount];
        } else {
            $checks[] = ['key' => 'pending_critical', 'ok' => true, 'impact' => 0];
        }

        if ($predictiveAlertCount > 0) {
            $penalty = min(10, $predictiveAlertCount * 3);
            $score -= $penalty;
            $checks[] = ['key' => 'predictive_alerts', 'ok' => false, 'impact' => -$penalty, 'detail' => (string) $predictiveAlertCount];
        } else {
            $checks[] = ['key' => 'predictive_alerts', 'ok' => true, 'impact' => 0];
        }

        $score = max(0, min(100, $score));
        if ($score >= 85) {
            $level = 'excellent';
            $badge = 'success';
        } elseif ($score >= 65) {
            $level = 'good';
            $badge = 'info';
        } elseif ($score >= 40) {
            $level = 'warning';
            $badge = 'warning';
        } else {
            $level = 'critical';
            $badge = 'danger';
        }

        return [
            'score'  => $score,
            'level'  => $level,
            'badge'  => $badge,
            'checks' => $checks,
        ];
    }

    /**
     * Detect whether an event list shows both reconnaissance and critical exploit attempts.
     *
     * @param Collection<int, mixed> $events Event collection.
     *
     * @return bool
     */
    protected static function hasReconToExploitSequence(Collection $events): bool
    {
        $hasRecon = false;
        $hasExploit = false;

        foreach ($events as $event) {
            $module = (string) ($event->module ?? '');
            if (in_array($module, self::RECON_MODULES, true)) {
                $hasRecon = true;
            }
            if (in_array($module, ['sql_injection', 'rce', 'lfi', 'path_traversal', 'xss'], true)) {
                $hasExploit = true;
            }
            if ($hasRecon && $hasExploit) {
                return true;
            }
        }

        return false;
    }

    /**
     * Load events belonging to an exact IP or CIDR range.
     *
     * @param string $target IP or CIDR.
     * @param bool   $isCidr Whether target is CIDR notation.
     * @param int    $limit  Maximum rows to inspect.
     *
     * @return Collection<int, WafuEvent>
     */
    protected static function loadEventsForTarget(string $target, bool $isCidr, int $limit): Collection
    {
        if (!static::eventsTableExists()) {
            return collect();
        }

        $columns = ['id', 'ip', 'method', 'uri', 'module', 'action', 'reason', 'status_code', 'user_agent', 'blocked', 'created_at'];

        if (!$isCidr) {
            return WafuEvent::query()
                ->select($columns)
                ->where('ip', $target)
                ->orderBy('id', 'desc')
                ->limit($limit)
                ->get();
        }

        $query = WafuEvent::query()->select($columns)->orderBy('id', 'desc');
        $prefix = static::sqlPrefixForCidr($target);
        if ($prefix !== null) {
            $query->where('ip', 'like', $prefix . '%');
        }

        return $query->limit($limit * 3)
            ->get()
            ->filter(static fn (WafuEvent $event) => WafuBlock::ipMatchesCidr((string) $event->ip, $target))
            ->take($limit)
            ->values();
    }

    /**
     * Load follow-up attacker journal entries for an exact IP or CIDR range.
     *
     * @param string $target IP or CIDR.
     * @param bool   $isCidr Whether target is CIDR notation.
     * @param int    $limit  Maximum rows to inspect.
     *
     * @return Collection<int, WafuJournal>
     */
    protected static function loadJournalsForTarget(string $target, bool $isCidr, int $limit): Collection
    {
        if (!static::journalsTableExists()) {
            return collect();
        }

        $columns = ['id', 'ip', 'method', 'uri', 'phase', 'watch', 'decision', 'reason', 'status_code', 'user_agent', 'created_at'];

        if (!$isCidr) {
            return WafuJournal::query()
                ->select($columns)
                ->where('ip', $target)
                ->orderBy('id', 'desc')
                ->limit($limit)
                ->get();
        }

        $query = WafuJournal::query()->select($columns)->orderBy('id', 'desc');
        $prefix = static::sqlPrefixForCidr($target);
        if ($prefix !== null) {
            $query->where('ip', 'like', $prefix . '%');
        }

        return $query->limit($limit * 3)
            ->get()
            ->filter(static fn (WafuJournal $entry) => WafuBlock::ipMatchesCidr((string) $entry->ip, $target))
            ->take($limit)
            ->values();
    }

    /**
     * Find other attacking IPs in the same /24 or /64 subnet.
     *
     * @param string $subnet        CIDR subnet.
     * @param string $excludeTarget Primary IP/CIDR to exclude.
     * @param int    $limit         Maximum neighbors to return.
     *
     * @return array<int, array<string, mixed>>
     */
    protected static function loadSubnetNeighbors(string $subnet, string $excludeTarget, int $limit): array
    {
        if (!static::eventsTableExists()) {
            return [];
        }

        $prefix = static::sqlPrefixForCidr($subnet);
        if ($prefix === null) {
            return [];
        }

        $rows = WafuEvent::query()
            ->selectRaw('ip, COUNT(*) as events_count, MAX(created_at) as last_seen')
            ->where('ip', 'like', $prefix . '%')
            ->groupBy('ip')
            ->orderByDesc('events_count')
            ->limit(100)
            ->get();

        $neighbors = [];
        $neighborIps = [];
        foreach ($rows as $row) {
            $ip = (string) $row->ip;
            if ($ip === $excludeTarget || !WafuBlock::ipMatchesCidr($ip, $subnet)) {
                continue;
            }

            $neighborIps[] = $ip;
            $neighbors[] = [
                'ip'           => $ip,
                'events_count' => (int) $row->events_count,
                'last_seen'    => (string) ($row->last_seen ?? ''),
                'is_blocked'   => WafuBlock::isBlocked($ip),
                'block_id'     => null,
            ];

            if (count($neighbors) >= $limit) {
                break;
            }
        }

        if (!empty($neighborIps) && static::blocksTableExists()) {
            $blockIds = WafuBlock::query()
                ->whereIn('ip', $neighborIps)
                ->pluck('id', 'ip')
                ->all();

            foreach ($neighbors as $index => $neighbor) {
                $ip = $neighbor['ip'];
                $neighbors[$index]['block_id'] = isset($blockIds[$ip]) ? (int) $blockIds[$ip] : null;
            }
        }

        return $neighbors;
    }

    /**
     * Build a conservative SQL LIKE prefix for a CIDR to narrow down candidate rows.
     *
     * @param string $cidr CIDR notation.
     *
     * @return string|null
     */
    protected static function sqlPrefixForCidr(string $cidr): ?string
    {
        if (!str_contains($cidr, '/')) {
            return null;
        }

        [$network, $bits] = explode('/', $cidr, 2);
        $bitsInt = (int) $bits;

        if (filter_var($network, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
            $parts = explode('.', $network);
            if ($bitsInt >= 24) {
                return "{$parts[0]}.{$parts[1]}.{$parts[2]}.";
            }
            if ($bitsInt >= 16) {
                return "{$parts[0]}.{$parts[1]}.";
            }
            if ($bitsInt >= 8) {
                return "{$parts[0]}.";
            }
        }

        if (filter_var($network, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false && $bitsInt >= 64) {
            $groups = explode(':', $network);
            if (count($groups) >= 4) {
                return implode(':', array_slice($groups, 0, 4)) . ':';
            }
        }

        return null;
    }

    /**
     * Format a human-readable block duration string.
     *
     * @param \DateTimeInterface|null $blockedAt   Block start time.
     * @param \DateTimeInterface|null $unblockedAt Unblock time, if unblocked.
     *
     * @return string
     */
    protected static function formatDuration(?\DateTimeInterface $blockedAt, ?\DateTimeInterface $unblockedAt): string
    {
        if ($blockedAt === null) {
            return '—';
        }

        $end = $unblockedAt ?? now();
        $diffSeconds = max(0, $end->getTimestamp() - $blockedAt->getTimestamp());

        if ($diffSeconds < 60) {
            return $diffSeconds . 's';
        }
        if ($diffSeconds < 3600) {
            return (int) floor($diffSeconds / 60) . 'm';
        }
        if ($diffSeconds < 86400) {
            $hours = (int) floor($diffSeconds / 3600);
            $mins = (int) floor(($diffSeconds % 3600) / 60);

            return "{$hours}h {$mins}m";
        }

        $days = (int) floor($diffSeconds / 86400);
        $hours = (int) floor(($diffSeconds % 86400) / 3600);

        return "{$days}d {$hours}h";
    }

    /**
     * Check whether the wafu_events table exists on the configured connection.
     *
     * @return bool
     */
    protected static function eventsTableExists(): bool
    {
        return WafuService::tableExists('events_table', 'wafu_events');
    }

    /**
     * Check whether the wafu_journals table exists on the configured connection.
     *
     * @return bool
     */
    protected static function journalsTableExists(): bool
    {
        return WafuService::tableExists('journals_table', 'wafu_journals');
    }

    /**
     * Check whether the wafu_blocks table exists on the configured connection.
     *
     * @return bool
     */
    protected static function blocksTableExists(): bool
    {
        return WafuService::tableExists('blocks_table', 'wafu_blocks');
    }

    /**
     * Check whether the wafu_rule_suggestions table exists on the configured connection.
     *
     * @return bool
     */
    protected static function suggestionsTableExists(): bool
    {
        return WafuService::tableExists('rule_suggestions_table', 'wafu_rule_suggestions');
    }
}
