<?php

namespace LaveroAdmin\Admin\Wafu\Console;

use Illuminate\Console\Command;
use LaveroAdmin\Admin\Wafu\Services\WafuRuleSuggestionService;
use LaveroAdmin\Admin\Wafu\Services\WafuService;
use LaveroAdmin\Admin\Wafu\Services\WafuThreatIntelService;

/**
 * Analyze recent WAFU events to generate predictive alerts and rule suggestions.
 */
class AnalyzeWafuCommand extends Command
{
    /**
     * Console command signature.
     *
     * @var string
     */
    protected $signature = 'wafu:analyze {--days=7 : Lookback window in days} {--prune-days=0 : Delete events and journals older than N days (0 disables pruning)}';

    /**
     * Console command description.
     *
     * @var string
     */
    protected $description = 'Analyze WAFU security events and generate rule suggestions and predictive insights';

    /**
     * Execute the console command.
     *
     * @return int
     */
    public function handle(): int
    {
        $days = max(1, min(90, (int) $this->option('days')));
        $result = WafuRuleSuggestionService::analyze($days);
        $posture = WafuThreatIntelService::getSecurityPosture($days);

        $this->info("WAFU Security Analysis ({$days}d)");
        $this->line('Posture Score: ' . ($posture['posture']['score'] ?? 0) . '/100 (' . ($posture['posture']['level'] ?? 'unknown') . ')');
        $this->line("Suggestions created: {$result['created']}");
        $this->line("Suggestions updated: {$result['updated']}");
        $this->line("Pending suggestions: {$result['total_pending']}");

        if ($result['auto_blocked_subnets'] > 0) {
            $this->warn("Auto-blocked subnets: {$result['auto_blocked_subnets']}");
        }

        $pruneDays = max(0, (int) $this->option('prune-days'));
        if ($pruneDays > 0) {
            $pruned = WafuService::pruneOldRecords($pruneDays, $pruneDays);
            $this->line("Pruned older than {$pruneDays}d: {$pruned['events']} events, {$pruned['journals']} journals");
        }

        return self::SUCCESS;
    }
}
