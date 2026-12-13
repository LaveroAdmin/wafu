<?php

namespace LaveroAdmin\Admin\Wafu\Jobs;

use Illuminate\Bus\Queueable;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Bus\Dispatchable;
use Illuminate\Queue\InteractsWithQueue;
use Illuminate\Queue\SerializesModels;
use Illuminate\Support\Facades\Log;
use LaveroAdmin\Admin\Wafu\Models\WafuJournal;

class StoreWafuJournalJob implements ShouldQueue
{
    use Dispatchable, InteractsWithQueue, Queueable, SerializesModels;

    public function __construct(
        public string $driver,
        public string $channel,
        public array $record
    ) {
    }

    public function handle(): void
    {
        try {
            if ($this->driver === 'laravel') {
                static::writeLog($this->channel, $this->record);

                return;
            }

            WafuJournal::create($this->record);
        } catch (\Throwable) {
        }
    }

    public static function writeLog(string $channel, array $record): void
    {
        $decision = (string) ($record['decision'] ?? 'allow');
        $watch = (string) ($record['watch'] ?? 'follow');
        $level = ($decision === 'block' || $watch === 'trigger') ? 'warning' : 'info';
        $message = sprintf(
            'WAFU journal %s %s %s %s',
            $decision,
            (string) ($record['ip'] ?? ''),
            (string) ($record['method'] ?? ''),
            (string) ($record['uri'] ?? '')
        );

        try {
            $logger = $channel !== '' ? Log::channel($channel) : Log::getFacadeRoot();
            $logger->log($level, $message, $record);
        } catch (\Throwable) {
            if ($channel !== '') {
                Log::log($level, $message, $record);
            }
        }
    }
}
