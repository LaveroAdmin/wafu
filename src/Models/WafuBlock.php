<?php

namespace LaveroAdmin\Admin\Wafu\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Facades\Cache;
use LaveroAdmin\Admin\Wafu\Services\WafuService;

class WafuBlock extends Model
{
    /**
     * Per-process blocked IP lookup cache.
     *
     * @var array{exact: array<string, bool>, cidrs: array<int, string>}|null
     */
    protected static ?array $blockedLookup = null;

    /**
     * Per-process individual IP decision cache.
     *
     * @var array<string, bool>
     */
    protected static array $ipDecisionCache = [];

    /**
     * Timestamp when the in-process blocked lookup cache was last populated.
     *
     * @var int
     */
    protected static int $blockedLookupLoadedAt = 0;

    protected const BLOCKED_LOOKUP_TTL = 60;

    protected const IP_DECISION_CACHE_LIMIT = 500;

    protected $table = 'wafu_blocks';

    protected $fillable = [
        'ip',
        'reason',
        'is_blocked',
        'blocked_at',
        'unblocked_at',
    ];

    protected $casts = [
        'is_blocked' => 'boolean',
        'blocked_at' => 'datetime',
        'unblocked_at' => 'datetime',
    ];

    public function __construct(array $attributes = [])
    {
        parent::__construct($attributes);

        $connection = config('admin.database.connection') ?: config('database.default');
        $this->setConnection($connection);
        $this->setTable(config('admin.extensions.wafu.blocks_table', 'wafu_blocks'));
    }

    public static function clearCache(): void
    {
        static::$blockedLookup = null;
        static::$ipDecisionCache = [];
        static::$blockedLookupLoadedAt = 0;

        try {
            Cache::forget('wafu_blocked_ips');
        } catch (\Throwable) {
        }

        WafuService::forgetPostureCache();
    }

    /**
     * Load the blocked rule list once per process and split exact IPs from CIDRs.
     *
     * @return array{exact: array<string, bool>, cidrs: array<int, string>}
     */
    protected static function blockedLookup(): array
    {
        $now = time();
        if (static::$blockedLookup !== null && ($now - static::$blockedLookupLoadedAt) < self::BLOCKED_LOOKUP_TTL) {
            return static::$blockedLookup;
        }

        static::$ipDecisionCache = [];

        $blockedList = Cache::remember('wafu_blocked_ips', 300, function () {
            if (!WafuService::tableExists('blocks_table', 'wafu_blocks')) {
                return [];
            }

            return static::where('is_blocked', true)->pluck('ip')->toArray();
        });

        $exact = [];
        $cidrs = [];
        foreach ((array) $blockedList as $rule) {
            if (!is_string($rule) || $rule === '') {
                continue;
            }
            if (str_contains($rule, '/')) {
                $cidrs[] = $rule;
            } else {
                $exact[$rule] = true;
            }
        }

        static::$blockedLookupLoadedAt = $now;

        return static::$blockedLookup = ['exact' => $exact, 'cidrs' => $cidrs];
    }

    public static function isBlocked(?string $ip = null): bool
    {
        if ($ip === null || $ip === '') {
            return false;
        }

        if (array_key_exists($ip, static::$ipDecisionCache)) {
            return static::$ipDecisionCache[$ip];
        }

        try {
            $lookup = static::blockedLookup();

            if (empty($lookup['exact']) && empty($lookup['cidrs'])) {
                $result = false;
            } elseif (isset($lookup['exact'][$ip])) {
                $result = true;
            } else {
                $result = false;
                foreach ($lookup['cidrs'] as $rule) {
                    if (static::ipMatchesCidr($ip, $rule)) {
                        $result = true;
                        break;
                    }
                }
            }

            if (count(static::$ipDecisionCache) >= self::IP_DECISION_CACHE_LIMIT) {
                static::$ipDecisionCache = [];
            }
            static::$ipDecisionCache[$ip] = $result;

            return $result;
        } catch (\Throwable) {
            return false;
        }
    }

    public static function ipMatchesCidr(string $ip, string $cidr): bool
    {
        if (!str_contains($cidr, '/')) {
            return $ip === $cidr;
        }

        [$subnet, $bits] = explode('/', $cidr, 2);
        if (!ctype_digit(trim($bits))) {
            return false;
        }

        $bitsInt = (int) trim($bits);
        $isV4 = filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false
            && filter_var($subnet, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false;
        $isV6 = filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false
            && filter_var($subnet, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false;

        if ($isV4 && ($bitsInt < 0 || $bitsInt > 32)) {
            return false;
        }
        if ($isV6 && ($bitsInt < 0 || $bitsInt > 128)) {
            return false;
        }
        if (!$isV4 && !$isV6) {
            return false;
        }

        try {
            return \Symfony\Component\HttpFoundation\IpUtils::checkIp($ip, $subnet . '/' . $bitsInt);
        } catch (\Throwable) {
            return false;
        }
    }

    public static function block(string $ip, string $reason = ''): static
    {
        $record = static::updateOrCreate(
            ['ip' => $ip],
            [
                'reason' => $reason ?: 'Blocked via LaveroAdmin',
                'is_blocked' => true,
                'blocked_at' => now(),
                'unblocked_at' => null,
            ]
        );

        static::clearCache();

        return $record;
    }

    public static function unblock(string $ip): ?static
    {
        $record = static::where('ip', $ip)->first();
        if ($record) {
            $record->update([
                'is_blocked' => false,
                'unblocked_at' => now(),
            ]);
            static::clearCache();
        }

        return $record;
    }

    public static function toggle(string $ip, ?string $reason = null): static
    {
        $record = static::firstOrNew(['ip' => $ip]);

        if ($record->exists && $record->is_blocked) {
            $record->is_blocked = false;
            $record->unblocked_at = now();
        } else {
            $record->is_blocked = true;
            $record->blocked_at = now();
            $record->unblocked_at = null;
            if ($reason) {
                $record->reason = $reason;
            } elseif (!$record->reason) {
                $record->reason = 'Manual toggle via LaveroAdmin';
            }
        }

        $record->save();
        static::clearCache();

        return $record;
    }

    protected static function booted(): void
    {
        static::saved(fn () => static::clearCache());
        static::deleted(fn () => static::clearCache());
    }
}
