<?php

namespace LaveroAdmin\Admin\Wafu\Audit;

use Bespredel\Wafu\Contracts\AuditWriter;
use LaveroAdmin\Admin\Wafu\Jobs\StoreWafuJournalJob;
use LaveroAdmin\Admin\Wafu\Models\WafuJournal;
use LaveroAdmin\Admin\Wafu\Services\WafuService;

/**
 * Sends the attacker journal to the Laravel log or the admin journal table.
 *
 * The kernel constructs this class without arguments. The package still keeps
 * its own short-lived file of watched IPs; this writer does not append a journal file.
 */
class WafuEventAuditWriter implements AuditWriter
{
    public function write(array $record): void
    {
        $normalized = $this->normalize($record);
        if ($normalized['ip'] === '') {
            return;
        }

        $normalized = WafuService::sanitizePayload($normalized);
        $driver = WafuService::getAccessLogDriver();
        $channel = WafuService::getAccessLogChannel();

        try {
            if (class_exists(StoreWafuJournalJob::class) && function_exists('dispatch')) {
                StoreWafuJournalJob::dispatch($driver, $channel, $normalized)->afterResponse();

                return;
            }
        } catch (\Throwable) {
        }

        register_shutdown_function(function () use ($driver, $channel, $normalized) {
            try {
                if ($driver === 'laravel') {
                    StoreWafuJournalJob::writeLog($channel, $normalized);

                    return;
                }

                WafuJournal::create($normalized);
            } catch (\Throwable) {
            }
        });
    }

    /**
     * @param array<string, mixed> $record
     *
     * @return array<string, mixed>
     */
    protected function normalize(array $record): array
    {
        $headers = is_array($record['headers'] ?? null) ? $record['headers'] : [];
        $userAgent = $headers['user-agent'] ?? null;
        $status = $record['status'] ?? null;
        $phase = (string) ($record['phase'] ?? 'request');
        $watch = (string) ($record['watch'] ?? 'follow');
        $decision = (string) ($record['decision'] ?? 'allow');
        $now = now();

        return [
            'ip'          => trim((string) ($record['ip'] ?? '')),
            'method'      => strtoupper(substr((string) ($record['method'] ?? 'GET'), 0, 10)),
            'uri'         => is_string($record['uri'] ?? null) ? $record['uri'] : '',
            'phase'       => in_array($phase, ['request', 'response'], true) ? $phase : 'request',
            'watch'       => in_array($watch, ['trigger', 'follow'], true) ? $watch : 'follow',
            'decision'    => in_array($decision, ['block', 'match', 'allow'], true) ? $decision : 'allow',
            'reason'      => mb_substr(trim((string) ($record['reason'] ?? '')), 0, 255),
            'status_code' => is_numeric($status) ? (int) $status : null,
            'user_agent'  => is_string($userAgent) ? mb_substr($userAgent, 0, 2000) : null,
            'headers'     => $headers,
            'query'       => is_array($record['query'] ?? null) ? $record['query'] : [],
            'body'        => is_array($record['body'] ?? null) ? $record['body'] : [],
            'cookies'     => is_array($record['cookies'] ?? null) ? $record['cookies'] : [],
            'match'       => is_array($record['match'] ?? null) ? $record['match'] : null,
            'created_at'  => $now,
            'updated_at'  => $now,
        ];
    }
}
