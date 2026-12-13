<?php

namespace LaveroAdmin\Admin\Wafu\Audit;

use Bespredel\Wafu\Contracts\AuditWriter;
use LaveroAdmin\Admin\Wafu\Services\WafuService;

/**
 * Stores WAFU attacker-journal follow-up records in the admin events table.
 *
 * The kernel constructs this class without arguments. Trigger rows are written
 * by WafuService::recordDecision, so this writer keeps only later requests from
 * a client that already matched a protection module.
 */
class WafuEventAuditWriter implements AuditWriter
{
    public function write(array $record): void
    {
        if (($record['watch'] ?? '') !== 'follow') {
            return;
        }

        $ip = trim((string) ($record['ip'] ?? ''));
        if ($ip === '') {
            return;
        }

        $headers = is_array($record['headers'] ?? null) ? $record['headers'] : [];
        $userAgent = $headers['user-agent'] ?? null;
        $status = $record['status'] ?? null;
        $reason = trim((string) ($record['reason'] ?? ''));

        WafuService::logEvent(
            ip: $ip,
            method: (string) ($record['method'] ?? 'GET'),
            uri: is_string($record['uri'] ?? null) ? $record['uri'] : '',
            module: 'access_log',
            action: 'follow',
            reason: $reason !== '' ? $reason : 'Recorded after a previous protection match',
            statusCode: is_numeric($status) ? (int) $status : 0,
            userAgent: is_string($userAgent) ? $userAgent : null,
            payload: [
                'phase'   => $record['phase'] ?? null,
                'watch'   => 'follow',
                'query'   => $record['query'] ?? [],
                'body'    => $record['body'] ?? [],
                'headers' => $headers,
                'cookies' => $record['cookies'] ?? [],
                'match'   => $record['match'] ?? null,
            ],
            blocked: false
        );
    }
}
