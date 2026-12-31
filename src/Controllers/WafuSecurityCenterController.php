<?php

namespace LaveroAdmin\Admin\Wafu\Controllers;

use Illuminate\Http\JsonResponse;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Routing\Controller;
use Illuminate\Support\Facades\Schema;
use LaveroAdmin\Admin\Facades\Admin;
use LaveroAdmin\Admin\Layout\Content;
use LaveroAdmin\Admin\Wafu\Models\WafuBlock;
use LaveroAdmin\Admin\Wafu\Models\WafuRuleSuggestion;
use LaveroAdmin\Admin\Wafu\Models\WafuSetting;
use LaveroAdmin\Admin\Wafu\Services\WafuRuleSuggestionService;
use LaveroAdmin\Admin\Wafu\Services\WafuService;
use LaveroAdmin\Admin\Wafu\Services\WafuThreatIntelService;

/**
 * Security Center dashboard, predictive alerts, rule suggestions queue, and visual rule builder.
 */
class WafuSecurityCenterController extends Controller
{
    /**
     * Render the Security Center screen.
     *
     * @param Request $request Current HTTP request.
     *
     * @return Content
     */
    public function index(Request $request): Content
    {
        return Admin::content(function (Content $content) use ($request) {
            $days = (int) $request->query('days', 7);
            if (!in_array($days, [1, 7, 30], true)) {
                $days = 7;
            }

            $statusFilter = (string) $request->query('status', WafuRuleSuggestion::STATUS_PENDING);
            if (!in_array($statusFilter, [
                WafuRuleSuggestion::STATUS_PENDING,
                WafuRuleSuggestion::STATUS_APPLIED,
                WafuRuleSuggestion::STATUS_DISMISSED,
                'all',
            ], true)) {
                $statusFilter = WafuRuleSuggestion::STATUS_PENDING;
            }

            $posture = WafuThreatIntelService::getSecurityPosture($days);
            $suggestions = collect();
            $counts = ['pending' => 0, 'applied' => 0, 'dismissed' => 0];
            $suggestionsTableReady = $this->suggestionsTableReady();

            if ($suggestionsTableReady) {
                $query = WafuRuleSuggestion::query()->orderByRaw(
                    "CASE severity WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 ELSE 4 END"
                )->orderByDesc('evidence_count')->orderByDesc('id');

                if ($statusFilter !== 'all') {
                    $query->where('status', $statusFilter);
                }

                $suggestions = $query->limit(50)->get();

                $rawCounts = WafuRuleSuggestion::query()
                    ->selectRaw('status, COUNT(*) as total')
                    ->groupBy('status')
                    ->pluck('total', 'status');

                foreach (['pending', 'applied', 'dismissed'] as $key) {
                    $counts[$key] = (int) ($rawCounts[$key] ?? 0);
                }
            }

            $predictiveAutoBlock = WafuService::isPredictiveAutoBlockEnabled();
            $patternModules = WafuRuleSuggestionService::PATTERN_MODULES;

            $content->title(trans('lavero-admin-wafu::wafu.security_center'));
            $content->description(trans('lavero-admin-wafu::wafu.security_center_desc'));

            $html = view('lavero-admin-wafu::center', compact(
                'days',
                'statusFilter',
                'posture',
                'suggestions',
                'counts',
                'suggestionsTableReady',
                'predictiveAutoBlock',
                'patternModules'
            ))->render();

            $content->body($html);
        });
    }

    /**
     * Run heuristic security analysis and refresh the suggestions queue.
     *
     * @param Request $request Current HTTP request.
     *
     * @return RedirectResponse
     */
    public function analyze(Request $request): RedirectResponse
    {
        $days = max(1, min(90, (int) $request->input('days', 7)));
        $result = WafuRuleSuggestionService::analyze($days);

        admin_toastr(trans('lavero-admin-wafu::wafu.analyze_done_msg', [
            'created' => $result['created'],
            'updated' => $result['updated'],
            'pending' => $result['total_pending'],
        ]), 'success');

        return redirect()->route('wafu.center', ['days' => in_array($days, [1, 7, 30], true) ? $days : 7]);
    }

    /**
     * Toggle the opt-in predictive subnet auto-blocking setting.
     *
     * @param Request $request Current HTTP request.
     *
     * @return RedirectResponse
     */
    public function togglePredictive(Request $request): RedirectResponse
    {
        $enabled = $request->boolean('predictive_auto_block_enabled');
        WafuSetting::set('predictive_auto_block_enabled', $enabled);
        WafuService::forgetKernel();

        admin_toastr(
            $enabled
                ? trans('lavero-admin-wafu::wafu.predictive_enabled_msg')
                : trans('lavero-admin-wafu::wafu.predictive_disabled_msg'),
            'success'
        );

        return back();
    }

    /**
     * Apply a pending rule suggestion.
     *
     * @param Request $request Current HTTP request.
     * @param mixed   $id      Suggestion identifier.
     *
     * @return RedirectResponse
     */
    public function applySuggestion(Request $request, mixed $id): RedirectResponse
    {
        $suggestion = WafuRuleSuggestion::findOrFail($id);
        $overrideValue = $request->filled('rule_value') ? (string) $request->input('rule_value') : null;
        $adminUser = Admin::user();
        $adminId = $adminUser ? (int) $adminUser->getAuthIdentifier() : null;

        $result = WafuRuleSuggestionService::apply($suggestion, $overrideValue, $adminId);
        admin_toastr($result['message'], $result['ok'] ? 'success' : 'error');

        return back();
    }

    /**
     * Dismiss a rule suggestion.
     *
     * @param mixed $id Suggestion identifier.
     *
     * @return RedirectResponse
     */
    public function dismissSuggestion(mixed $id): RedirectResponse
    {
        $suggestion = WafuRuleSuggestion::findOrFail($id);
        WafuRuleSuggestionService::dismiss($suggestion);

        admin_toastr(trans('lavero-admin-wafu::wafu.sug_dismissed_msg'), 'success');

        return back();
    }

    /**
     * Preview how a proposed rule matches historical WAF events.
     *
     * @param Request $request Current HTTP request.
     *
     * @return JsonResponse
     */
    public function dryRun(Request $request): JsonResponse
    {
        $type = (string) $request->input('type', WafuRuleSuggestion::TYPE_CUSTOM_PATTERN);
        $module = $request->input('module') ? (string) $request->input('module') : null;
        $value = trim((string) $request->input('rule_value', ''));
        $matchType = (string) $request->input('match_type', '');
        $days = max(1, min(90, (int) $request->input('days', 30)));

        if ($matchType !== '' && $matchType !== 'prefix' && $type === WafuRuleSuggestion::TYPE_CUSTOM_PATTERN) {
            $built = WafuRuleSuggestionService::buildSafePattern($matchType, $value);
            if ($built === '') {
                return response()->json([
                    'ok'             => false,
                    'error'          => trans('lavero-admin-wafu::wafu.sug_invalid_regex'),
                    'matched_events' => 0,
                    'unique_ips'     => 0,
                    'samples'        => [],
                ], 422);
            }
            $value = $built;
        }

        if ($matchType === 'prefix') {
            $type = WafuRuleSuggestion::TYPE_URI_DENY_PREFIX;
        }

        $result = WafuRuleSuggestionService::dryRun($type, $module, $value, $days);

        return response()->json($result, $result['ok'] ? 200 : 422);
    }

    /**
     * Create and activate a custom rule from the visual rule builder.
     *
     * @param Request $request Current HTTP request.
     *
     * @return RedirectResponse
     */
    public function storeCustomRule(Request $request): RedirectResponse
    {
        $module = trim((string) $request->input('module', 'uri_rules'));
        $matchType = trim((string) $request->input('match_type', 'contains'));
        $rawValue = trim((string) $request->input('value', ''));
        $title = trim((string) $request->input('title', ''));

        if (!in_array($module, WafuRuleSuggestionService::PATTERN_MODULES, true)) {
            admin_toastr(trans('lavero-admin-wafu::wafu.sug_unsupported_type'), 'error');

            return back();
        }

        if ($rawValue === '') {
            admin_toastr(trans('lavero-admin-wafu::wafu.sug_empty_value'), 'error');

            return back();
        }

        $isUriPrefix = $module === 'uri_rules' && $matchType === 'prefix';
        if ($isUriPrefix) {
            $ruleValue = str_starts_with($rawValue, '/') ? $rawValue : '/' . $rawValue;
            WafuService::addCustomUriDenyPrefix($ruleValue);
            WafuSetting::set('mod_uri_rules', true);
            $type = WafuRuleSuggestion::TYPE_URI_DENY_PREFIX;
            $targetKey = 'uri_rules_deny_prefix';
        } else {
            $ruleValue = WafuRuleSuggestionService::buildSafePattern($matchType, $rawValue);
            if ($ruleValue === '') {
                admin_toastr(trans('lavero-admin-wafu::wafu.sug_invalid_regex'), 'error');

                return back();
            }
            WafuService::addCustomModulePattern($module, $ruleValue);
            WafuSetting::set("mod_{$module}", true);
            $type = $module === 'bad_bots'
                ? WafuRuleSuggestion::TYPE_BAD_BOT_UA
                : WafuRuleSuggestion::TYPE_CUSTOM_PATTERN;
            $targetKey = "mod_{$module}_custom_patterns";
        }

        WafuService::forgetKernel();

        if ($this->suggestionsTableReady()) {
            $adminUser = Admin::user();
            $fingerprint = WafuRuleSuggestion::makeFingerprint($type, $module, $ruleValue);
            WafuRuleSuggestion::query()->updateOrCreate(
                ['fingerprint' => $fingerprint],
                [
                    'type'           => $type,
                    'module'         => $module,
                    'severity'       => 'medium',
                    'confidence'     => 100,
                    'status'         => WafuRuleSuggestion::STATUS_APPLIED,
                    'title'          => $title !== '' ? mb_substr($title, 0, 255) : "Custom {$module} rule",
                    'rationale'      => 'Created via Security Center rule builder',
                    'target_key'     => $targetKey,
                    'rule_value'     => $ruleValue,
                    'evidence_count' => 0,
                    'applied_at'     => now(),
                    'applied_by'     => $adminUser ? (int) $adminUser->getAuthIdentifier() : null,
                ]
            );
        }

        admin_toastr(trans('lavero-admin-wafu::wafu.rule_created_msg', ['rule' => $ruleValue]), 'success');

        return back();
    }

    /**
     * Block a public CIDR subnet directly from the Security Center or block dossier.
     *
     * @param Request $request Current HTTP request.
     *
     * @return RedirectResponse
     */
    public function blockSubnet(Request $request): RedirectResponse
    {
        $subnet = trim((string) $request->input('subnet', ''));
        $reason = trim((string) $request->input('reason', 'Subnet blocked from Security Center'));

        if (!str_contains($subnet, '/') || !WafuThreatIntelService::isPublicCidr($subnet)) {
            admin_toastr(trans('lavero-admin-wafu::wafu.sug_invalid_cidr'), 'error');

            return back();
        }

        WafuBlock::block($subnet, mb_substr($reason, 0, 250));
        admin_toastr(trans('lavero-admin-wafu::wafu.ip_blocked_msg', ['ip' => $subnet]), 'success');

        return back();
    }

    /**
     * Check whether the wafu_rule_suggestions migration has been run.
     *
     * @return bool
     */
    protected function suggestionsTableReady(): bool
    {
        try {
            $connection = config('admin.database.connection') ?: config('database.default');
            $table = config('admin.extensions.wafu.rule_suggestions_table', 'wafu_rule_suggestions');

            return Schema::connection($connection)->hasTable($table);
        } catch (\Throwable) {
            return false;
        }
    }
}
