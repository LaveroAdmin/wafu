<?php

namespace LaveroAdmin\Admin\Wafu\Controllers;

use Illuminate\Http\JsonResponse;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Routing\Controller;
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

            $activeTab = (string) $request->query('tab', 'overview');
            if (!in_array($activeTab, ['overview', 'suggestions', 'rules', 'remote'], true)) {
                $activeTab = 'overview';
            }

            $severityFilter = (string) $request->query('severity', 'all');
            if (!in_array($severityFilter, ['all', 'critical', 'high', 'medium', 'low'], true)) {
                $severityFilter = 'all';
            }

            $posture = WafuThreatIntelService::getSecurityPosture($days);
            $suggestions = collect();
            $counts = ['pending' => 0, 'applied' => 0, 'dismissed' => 0];
            $safePendingCount = 0;
            $suggestionsTableReady = $this->suggestionsTableReady();

            if ($suggestionsTableReady) {
                $query = WafuRuleSuggestion::query()->orderByRaw(
                    "CASE severity WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 ELSE 4 END"
                )->orderByDesc('evidence_count')->orderByDesc('id');

                if ($statusFilter !== 'all') {
                    $query->where('status', $statusFilter);
                }

                if ($severityFilter !== 'all') {
                    $query->where('severity', $severityFilter);
                }

                $suggestions = $query->limit(50)->get();

                $rawCounts = WafuRuleSuggestion::query()
                    ->selectRaw('status, COUNT(*) as total')
                    ->groupBy('status')
                    ->pluck('total', 'status');

                foreach (['pending', 'applied', 'dismissed'] as $key) {
                    $counts[$key] = (int) ($rawCounts[$key] ?? 0);
                }

                $safePendingCount = (int) WafuRuleSuggestion::query()
                    ->where('status', WafuRuleSuggestion::STATUS_PENDING)
                    ->where('confidence', '>=', 85)
                    ->whereIn('type', [
                        WafuRuleSuggestion::TYPE_URI_DENY_PREFIX,
                        WafuRuleSuggestion::TYPE_BAD_BOT_UA,
                        WafuRuleSuggestion::TYPE_IP_BLOCK,
                        WafuRuleSuggestion::TYPE_CIDR_BLOCK,
                        WafuRuleSuggestion::TYPE_MODULE_HARDENING,
                    ])
                    ->count();
            }

            $predictiveAutoBlock = WafuService::isPredictiveAutoBlockEnabled();
            $patternModules = WafuRuleSuggestionService::PATTERN_MODULES;
            $builderModules = $this->buildBuilderModules($patternModules);
            $rulesData = $this->buildRulesManagerData();
            $remoteRules = $this->buildRemoteRulesInfo();
            $moduleLabels = [];
            foreach ($rulesData as $row) {
                $moduleLabels[(string) $row['key']] = (string) $row['label'];
            }

            $content->title(trans('lavero-admin-wafu::wafu.security_center'));
            $content->description(trans('lavero-admin-wafu::wafu.security_center_desc'));

            $html = view('lavero-admin-wafu::center', compact(
                'days',
                'statusFilter',
                'severityFilter',
                'activeTab',
                'posture',
                'suggestions',
                'counts',
                'safePendingCount',
                'suggestionsTableReady',
                'predictiveAutoBlock',
                'patternModules',
                'builderModules',
                'rulesData',
                'remoteRules',
                'moduleLabels'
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
     * Change a suggestion status (pending, applied, dismissed) and optionally edit its rule value.
     *
     * @param Request $request Current HTTP request.
     * @param mixed   $id      Suggestion identifier.
     *
     * @return RedirectResponse
     */
    public function updateSuggestionStatus(Request $request, mixed $id): RedirectResponse
    {
        $suggestion = WafuRuleSuggestion::findOrFail($id);
        $target = (string) $request->input('status', '');
        $override = $request->filled('rule_value') ? trim((string) $request->input('rule_value')) : null;

        if (!in_array($target, [
            WafuRuleSuggestion::STATUS_PENDING,
            WafuRuleSuggestion::STATUS_APPLIED,
            WafuRuleSuggestion::STATUS_DISMISSED,
        ], true)) {
            admin_toastr(trans('lavero-admin-wafu::wafu.sug_unsupported_type'), 'error');

            return back();
        }

        if ($target === WafuRuleSuggestion::STATUS_APPLIED) {
            $adminUser = Admin::user();
            $adminId = $adminUser ? (int) $adminUser->getAuthIdentifier() : null;
            $result = WafuRuleSuggestionService::apply($suggestion, $override, $adminId);
            admin_toastr($result['message'], $result['ok'] ? 'success' : 'error');

            return back();
        }

        if ($target === WafuRuleSuggestion::STATUS_PENDING) {
            if ($suggestion->status === WafuRuleSuggestion::STATUS_APPLIED) {
                $result = WafuRuleSuggestionService::revert($suggestion);
                $suggestion->refresh();
                if ($override !== null && $override !== '' && $override !== (string) $suggestion->rule_value) {
                    $edited = WafuRuleSuggestionService::updateValue($suggestion, $override);
                    if (!$edited['ok']) {
                        admin_toastr($edited['message'], 'error');

                        return back();
                    }
                }
                admin_toastr($result['message'], 'success');

                return back();
            }

            if ($override !== null && $override !== '' && $override !== (string) $suggestion->rule_value) {
                $edited = WafuRuleSuggestionService::updateValue($suggestion, $override);
                if (!$edited['ok']) {
                    admin_toastr($edited['message'], 'error');

                    return back();
                }
            }

            WafuRuleSuggestionService::reset($suggestion);
            admin_toastr(trans('lavero-admin-wafu::wafu.sug_reopened_msg'), 'success');

            return back();
        }

        if ($override !== null && $override !== '' && $override !== (string) $suggestion->rule_value) {
            $edited = WafuRuleSuggestionService::updateValue($suggestion, $override);
            if (!$edited['ok']) {
                admin_toastr($edited['message'], 'error');

                return back();
            }
        }

        WafuRuleSuggestionService::dismiss($suggestion);
        admin_toastr(trans('lavero-admin-wafu::wafu.sug_dismissed_msg'), 'success');

        return back();
    }

    /**
     * Revert the live effect of an applied suggestion (when possible) and return it to pending.
     *
     * @param mixed $id Suggestion identifier.
     *
     * @return RedirectResponse
     */
    public function revertSuggestion(mixed $id): RedirectResponse
    {
        $suggestion = WafuRuleSuggestion::findOrFail($id);
        $result = WafuRuleSuggestionService::revert($suggestion);
        admin_toastr($result['message'], 'success');

        return back();
    }

    /**
     * Bulk-apply high-confidence safe pending suggestions.
     *
     * @return RedirectResponse
     */
    public function applySafeSuggestions(): RedirectResponse
    {
        $adminUser = Admin::user();
        $adminId = $adminUser ? (int) $adminUser->getAuthIdentifier() : null;
        $result = WafuRuleSuggestionService::applyHighConfidencePending($adminId);

        admin_toastr(trans('lavero-admin-wafu::wafu.apply_safe_done_msg', [
            'applied' => $result['applied'],
            'skipped' => $result['skipped'],
        ]), $result['applied'] > 0 ? 'success' : 'info');

        return back();
    }

    /**
     * Save, disable, enable, or restore an override for a built-in signature or URI prefix.
     *
     * @param Request $request Current HTTP request.
     *
     * @return RedirectResponse
     */
    public function saveBuiltinOverride(Request $request): RedirectResponse
    {
        $module = trim((string) $request->input('module', ''));
        $kind = (string) $request->input('kind', 'pattern') === 'prefix' ? 'prefix' : 'pattern';
        $original = (string) $request->input('original', '');
        $action = (string) $request->input('action', 'restore');
        $replacementInput = (string) $request->input('replacement', '');

        $replacement = match ($action) {
            'disable' => '',
            'edit'    => trim($replacementInput),
            default   => null,
        };

        if ($action === 'edit' && $replacement === '') {
            admin_toastr(trans('lavero-admin-wafu::wafu.sug_empty_value'), 'error');

            return redirect()->route('wafu.center', ['tab' => 'rules']);
        }

        $ok = WafuService::setBuiltinOverride($module, $kind, $original, $replacement);
        if (!$ok) {
            admin_toastr(trans('lavero-admin-wafu::wafu.builtin_override_failed_msg'), 'error');

            return redirect()->route('wafu.center', ['tab' => 'rules']);
        }

        admin_toastr(trans('lavero-admin-wafu::wafu.builtin_override_saved_msg'), 'success');

        return redirect()->route('wafu.center', ['tab' => 'rules']);
    }

    /**
     * Restore all built-in signatures or URI prefixes of a module to packaged defaults.
     *
     * @param Request $request Current HTTP request.
     *
     * @return RedirectResponse
     */
    public function resetBuiltinOverrides(Request $request): RedirectResponse
    {
        $module = trim((string) $request->input('module', ''));
        $kind = (string) $request->input('kind', 'all');

        $ok = false;
        if ($kind === 'all' && $module === 'uri_rules') {
            $p = WafuService::resetBuiltinOverrides('uri_rules', 'prefix');
            $r = WafuService::resetBuiltinOverrides('uri_rules', 'pattern');
            $ok = $p || $r;
        } else {
            $normalizedKind = $kind === 'prefix' ? 'prefix' : 'pattern';
            $ok = WafuService::resetBuiltinOverrides($module, $normalizedKind);
        }

        admin_toastr(
            $ok
                ? trans('lavero-admin-wafu::wafu.builtin_override_reset_msg')
                : trans('lavero-admin-wafu::wafu.builtin_override_failed_msg'),
            $ok ? 'success' : 'error'
        );

        return redirect()->route('wafu.center', ['tab' => 'rules']);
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

        if ($module === 'uri_rules' && $matchType === 'prefix') {
            $type = WafuRuleSuggestion::TYPE_URI_DENY_PREFIX;
        } elseif ($matchType !== '' && $type === WafuRuleSuggestion::TYPE_CUSTOM_PATTERN) {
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
            $ruleValue = WafuService::normalizeUriPrefix($rawValue);
            if ($ruleValue === '') {
                admin_toastr(trans('lavero-admin-wafu::wafu.sug_empty_value'), 'error');

                return back();
            }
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
                    'title'          => $title !== '' ? mb_substr($title, 0, 255) : trans('lavero-admin-wafu::wafu.custom_rule_default_title', ['module' => $this->moduleLabel($module)]),
                    'rationale'      => trans('lavero-admin-wafu::wafu.rule_builder_rationale'),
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
        $reason = trim((string) $request->input('reason', ''));
        if ($reason === '') {
            $reason = trans('lavero-admin-wafu::wafu.block_subnet_reason_default');
        }

        if (!str_contains($subnet, '/') || !WafuThreatIntelService::isPublicCidr($subnet)) {
            admin_toastr(trans('lavero-admin-wafu::wafu.sug_invalid_cidr'), 'error');

            return back();
        }

        WafuBlock::block($subnet, mb_substr($reason, 0, 250));
        admin_toastr(trans('lavero-admin-wafu::wafu.ip_blocked_msg', ['ip' => $subnet]), 'success');

        return back();
    }

    /**
     * Update a module's enabled state, action/targets, or threshold settings from the Security Center.
     *
     * @param Request $request Current HTTP request.
     *
     * @return RedirectResponse
     */
    public function saveModuleRuleConfig(Request $request): RedirectResponse
    {
        $module = trim((string) $request->input('module', ''));
        $intent = (string) $request->input('intent', 'toggle');

        if (!in_array($module, WafuService::TOGGLEABLE_MODULES, true)) {
            admin_toastr(trans('lavero-admin-wafu::wafu.sug_unsupported_type'), 'error');

            return back();
        }

        $validActions = ['block', 'challenge', 'log'];
        $validTargets = ['query', 'body', 'cookies', 'uri', 'headers'];
        $actionModules = ['sql_injection', 'xss', 'rce', 'lfi', 'path_traversal', 'bad_bots'];
        $targetModules = ['sql_injection', 'xss', 'rce', 'lfi', 'path_traversal'];

        if ($intent === 'toggle') {
            $enabled = $request->boolean('enabled');
            WafuSetting::set("mod_{$module}", $enabled);
            WafuService::forgetKernel();

            admin_toastr(
                $enabled
                    ? trans('lavero-admin-wafu::wafu.module_enabled_msg', ['module' => $this->moduleLabel($module)])
                    : trans('lavero-admin-wafu::wafu.module_disabled_msg', ['module' => $this->moduleLabel($module)]),
                'success'
            );

            return back();
        }

        if ($intent === 'rules') {
            if (in_array($module, $actionModules, true)) {
                $action = (string) $request->input('action', 'block');
                WafuSetting::set("mod_{$module}_action", in_array($action, $validActions, true) ? $action : 'block');

                if (in_array($module, $targetModules, true)) {
                    $targets = array_values(array_intersect((array) $request->input('targets', []), $validTargets));
                    WafuSetting::set("mod_{$module}_targets", $targets);
                }
            }
        } elseif ($intent === 'thresholds') {
            $keyBy = (string) $request->input('key_by', 'ip');
            $action = (string) $request->input('action', 'challenge');
            $keyBy = in_array($keyBy, ['ip', 'ip+uri'], true) ? $keyBy : 'ip';
            $action = in_array($action, $validActions, true) ? $action : 'challenge';

            if ($module === 'rate_limit') {
                WafuSetting::set('rate_limit_limit', max(1, (int) $request->input('limit', 120)));
                WafuSetting::set('rate_limit_interval', max(1, (int) $request->input('interval', 60)));
                WafuSetting::set('rate_limit_key_by', $keyBy);
                WafuSetting::set('rate_limit_action', $action);
            } elseif ($module === 'not_found_abuse') {
                WafuSetting::set('not_found_threshold', max(1, (int) $request->input('limit', 20)));
                WafuSetting::set('not_found_interval', max(1, (int) $request->input('interval', 300)));
                WafuSetting::set('not_found_key_by', $keyBy);
                WafuSetting::set('not_found_action', $action);
            }
        }

        WafuService::forgetKernel();
        admin_toastr(trans('lavero-admin-wafu::wafu.saved_successfully'), 'success');

        return back();
    }

    /**
     * Edit an existing custom module pattern or URI deny prefix.
     *
     * @param Request $request Current HTTP request.
     *
     * @return RedirectResponse
     */
    public function updateCustomRule(Request $request): RedirectResponse
    {
        $module = trim((string) $request->input('module', ''));
        $kind = (string) $request->input('kind', 'pattern') === 'prefix' ? 'prefix' : 'pattern';
        $old = trim((string) $request->input('old', ''));
        $value = trim((string) $request->input('value', ''));

        if ($kind === 'prefix') {
            if ($module !== 'uri_rules') {
                admin_toastr(trans('lavero-admin-wafu::wafu.sug_unsupported_type'), 'error');

                return back();
            }

            $oldNormalized = WafuService::normalizeUriPrefix($old);
            $newNormalized = WafuService::normalizeUriPrefix($value);
            if ($oldNormalized === '' || $newNormalized === '') {
                admin_toastr(trans('lavero-admin-wafu::wafu.sug_empty_value'), 'error');

                return back();
            }

            WafuService::replaceCustomUriDenyPrefix($oldNormalized, $newNormalized);
            WafuSetting::set('mod_uri_rules', true);
            WafuService::forgetKernel();
            $this->syncSuggestionValue(WafuRuleSuggestion::TYPE_URI_DENY_PREFIX, null, $oldNormalized, $newNormalized);

            admin_toastr(trans('lavero-admin-wafu::wafu.rule_updated_msg', ['rule' => $newNormalized]), 'success');

            return back();
        }

        if (!in_array($module, WafuRuleSuggestionService::PATTERN_MODULES, true)) {
            admin_toastr(trans('lavero-admin-wafu::wafu.sug_unsupported_type'), 'error');

            return back();
        }

        $normalized = WafuService::normalizeCustomPattern($value);
        if ($old === '' || $normalized === '') {
            admin_toastr(trans('lavero-admin-wafu::wafu.sug_invalid_regex'), 'error');

            return back();
        }

        WafuService::replaceCustomModulePattern($module, $old, $normalized);
        WafuSetting::set("mod_{$module}", true);
        WafuService::forgetKernel();

        $type = $module === 'bad_bots'
            ? WafuRuleSuggestion::TYPE_BAD_BOT_UA
            : WafuRuleSuggestion::TYPE_CUSTOM_PATTERN;
        $this->syncSuggestionValue($type, $module, $old, $normalized);

        admin_toastr(trans('lavero-admin-wafu::wafu.rule_updated_msg', ['rule' => $normalized]), 'success');

        return back();
    }

    /**
     * Delete a custom module pattern or URI deny prefix.
     *
     * @param Request $request Current HTTP request.
     *
     * @return RedirectResponse
     */
    public function deleteCustomRule(Request $request): RedirectResponse
    {
        $module = trim((string) $request->input('module', ''));
        $kind = (string) $request->input('kind', 'pattern') === 'prefix' ? 'prefix' : 'pattern';
        $value = trim((string) $request->input('value', ''));
        $removed = false;

        if ($kind === 'prefix') {
            if ($module !== 'uri_rules') {
                admin_toastr(trans('lavero-admin-wafu::wafu.sug_unsupported_type'), 'error');

                return back();
            }

            $normalized = WafuService::normalizeUriPrefix($value);
            $removed = $normalized !== '' && WafuService::removeCustomUriDenyPrefix($normalized);
            if ($removed) {
                WafuService::forgetKernel();
                $this->syncSuggestionValue(WafuRuleSuggestion::TYPE_URI_DENY_PREFIX, null, $normalized, null);
            }
        } elseif (in_array($module, WafuRuleSuggestionService::PATTERN_MODULES, true)) {
            $removed = WafuService::removeCustomModulePattern($module, $value);
            if ($removed) {
                WafuService::forgetKernel();
                $type = $module === 'bad_bots'
                    ? WafuRuleSuggestion::TYPE_BAD_BOT_UA
                    : WafuRuleSuggestion::TYPE_CUSTOM_PATTERN;
                $this->syncSuggestionValue($type, $module, $value, null);
            }
        }

        admin_toastr(
            $removed
                ? trans('lavero-admin-wafu::wafu.rule_deleted_msg', ['rule' => $value])
                : trans('lavero-admin-wafu::wafu.rule_not_found_msg'),
            $removed ? 'success' : 'error'
        );

        return back();
    }

    /**
     * Refresh the signed remote ruleset directly from the Security Center.
     *
     * @param Request $request Current HTTP request.
     *
     * @return RedirectResponse
     */
    public function refreshRemoteRules(Request $request): RedirectResponse
    {
        $result = WafuService::refreshRemoteRules();
        admin_toastr(
            trans('lavero-admin-wafu::wafu.' . $result['code']),
            $result['ok'] ? 'success' : 'error'
        );

        return back();
    }

    /**
     * Keep persisted suggestion values in sync when a custom rule is edited or deleted.
     *
     * @param string      $type    Suggestion type constant.
     * @param string|null $module  Module filter.
     * @param string      $oldValue Previous rule value.
     * @param string|null $newValue New rule value or null when the rule was deleted.
     *
     * @return void
     */
    protected function syncSuggestionValue(string $type, ?string $module, string $oldValue, ?string $newValue): void
    {
        if (!$this->suggestionsTableReady()) {
            return;
        }

        try {
            $query = WafuRuleSuggestion::query()
                ->where('type', $type)
                ->where('rule_value', $oldValue);
            if ($module !== null) {
                $query->where('module', $module);
            }

            foreach ($query->get() as $suggestion) {
                if ($newValue === null) {
                    if ($suggestion->status === WafuRuleSuggestion::STATUS_APPLIED) {
                        $suggestion->update([
                            'status'       => WafuRuleSuggestion::STATUS_PENDING,
                            'applied_at'   => null,
                            'applied_by'   => null,
                            'dismissed_at' => null,
                        ]);
                    }
                    continue;
                }

                $fingerprint = WafuRuleSuggestion::makeFingerprint(
                    $suggestion->type,
                    $suggestion->module,
                    $newValue
                );
                $collision = WafuRuleSuggestion::query()
                    ->where('fingerprint', $fingerprint)
                    ->where($suggestion->getKeyName(), '!=', $suggestion->getKey())
                    ->exists();

                $data = ['rule_value' => $newValue];
                if (!$collision) {
                    $data['fingerprint'] = $fingerprint;
                }
                $suggestion->update($data);
            }
        } catch (\Throwable) {
        }
    }

    /**
     * Build localized module metadata for the Visual Rule Builder.
     *
     * @param array<int, string> $patternModules Modules that accept custom patterns.
     *
     * @return array<string, array<string, mixed>>
     */
    protected function buildBuilderModules(array $patternModules): array
    {
        $meta = [
            'sql_injection'  => ['lang' => 'mod_sqli', 'examples' => ["' OR '1'='1", 'UNION SELECT username,password FROM users', 'SLEEP(5)']],
            'xss'            => ['lang' => 'mod_xss', 'examples' => ['<script>alert(1)</script>', 'javascript:alert(1)', '<img src=x onerror=alert(1)>']],
            'rce'            => ['lang' => 'mod_rce', 'examples' => ['; cat /etc/passwd', '| bash -i', '$(whoami)']],
            'lfi'            => ['lang' => 'mod_lfi', 'examples' => ['/etc/passwd', 'php://filter/convert.base64-encode', 'expect://id']],
            'path_traversal' => ['lang' => 'mod_traversal', 'examples' => ['../../etc/passwd', '%2e%2e%2f', '..\\..\\win.ini']],
            'bad_bots'       => ['lang' => 'mod_bad_bots', 'examples' => ['sqlmap', 'Nikto', 'python-requests']],
            'uri_rules'      => ['lang' => 'mod_uri_rules', 'examples' => ['/.env', '/wp-login.php', '/vendor/autoload.php']],
        ];

        $out = [];
        foreach ($patternModules as $mod) {
            $config = $meta[$mod] ?? ['lang' => 'module_label_' . $mod, 'examples' => []];
            $out[$mod] = [
                'key'         => $mod,
                'label'       => trans('lavero-admin-wafu::wafu.' . $config['lang']),
                'description' => trans('lavero-admin-wafu::wafu.' . $config['lang'] . '_desc'),
                'examples'    => $config['examples'],
            ];
        }

        return $out;
    }

    /**
     * Build editable rule settings for all WAF modules shown in the Security Center rule manager.
     *
     * @return array<int, array<string, mixed>>
     */
    protected function buildRulesManagerData(): array
    {
        $ruleset = WafuService::loadRuleset();
        $basePatterns = is_array($ruleset['config']['patterns'] ?? null) ? $ruleset['config']['patterns'] : [];
        $baseModules = is_array($ruleset['config']['modules'] ?? null) ? $ruleset['config']['modules'] : [];
        $remoteSnapshot = WafuService::remoteRulesSnapshot();
        $remoteConfig = is_array($remoteSnapshot['config'] ?? null) ? $remoteSnapshot['config'] : [];
        $remotePatterns = is_array($remoteConfig['patterns'] ?? null) ? $remoteConfig['patterns'] : [];
        $remoteModules = is_array($remoteConfig['modules'] ?? null) ? $remoteConfig['modules'] : [];

        $uriBasePrefixes = array_values(array_unique(array_merge(
            (array) config('wafu.modules.uri_rules.deny_prefix', []),
            (array) ($baseModules['uri_rules']['deny_prefix'] ?? [])
        )));

        $uriBaseRegex = [];
        $uriDenyEntries = array_merge(
            (array) config('wafu.modules.uri_rules.deny_regex', []),
            (array) ($baseModules['uri_rules']['deny_regex'] ?? [])
        );
        foreach ($uriDenyEntries as $entry) {
            if (!is_string($entry) || $entry === '') {
                continue;
            }
            if ($entry[0] === '/' || $entry[0] === '#') {
                $uriBaseRegex[] = $entry;
                continue;
            }
            foreach ((array) ($basePatterns[$entry] ?? []) as $pattern) {
                if (is_string($pattern) && $pattern !== '') {
                    $uriBaseRegex[] = $pattern;
                }
            }
        }
        $uriBaseRegex = array_values(array_unique($uriBaseRegex));

        $definitions = [
            'sql_injection' => ['lang' => 'mod_sqli', 'icon' => 'icon-database', 'color' => 'danger', 'pattern_set' => 'sql_keywords', 'has_action' => true, 'has_targets' => true],
            'xss' => ['lang' => 'mod_xss', 'icon' => 'icon-code', 'color' => 'warning', 'pattern_set' => 'xss_basic', 'has_action' => true, 'has_targets' => true],
            'rce' => ['lang' => 'mod_rce', 'icon' => 'icon-terminal', 'color' => 'danger', 'pattern_set' => 'rce_signatures', 'has_action' => true, 'has_targets' => true],
            'lfi' => ['lang' => 'mod_lfi', 'icon' => 'icon-file-alt', 'color' => 'warning', 'pattern_set' => 'lfi_files', 'has_action' => true, 'has_targets' => true],
            'path_traversal' => ['lang' => 'mod_traversal', 'icon' => 'icon-folder-open', 'color' => 'warning', 'pattern_set' => 'path_traversal', 'has_action' => true, 'has_targets' => true],
            'bad_bots' => ['lang' => 'mod_bad_bots', 'icon' => 'icon-robot', 'color' => 'info', 'pattern_set' => 'bad_bots_ua', 'has_action' => true, 'has_targets' => false],
            'uri_rules' => ['lang' => 'mod_uri_rules', 'icon' => 'icon-link', 'color' => 'secondary', 'pattern_set' => 'uri_deny', 'has_action' => false, 'has_targets' => false, 'is_uri' => true],
            'rate_limit' => ['lang' => 'mod_rate_limit', 'icon' => 'icon-tachometer-alt', 'color' => 'primary', 'threshold' => 'rate_limit'],
            'not_found_abuse' => ['lang' => 'mod_not_found_abuse', 'icon' => 'icon-search', 'color' => 'secondary', 'threshold' => 'not_found'],
            'ip_blocklist' => ['lang' => 'mod_ip_blocklist', 'icon' => 'icon-ban', 'color' => 'dark'],
            'method_allowlist' => ['lang' => 'mod_method_allowlist', 'icon' => 'icon-exchange-alt', 'color' => 'primary'],
        ];

        $moduleDefaults = [
            'sql_injection'  => ['action' => 'block', 'targets' => ['query', 'body', 'cookies']],
            'xss'            => ['action' => 'block', 'targets' => ['query', 'body', 'cookies']],
            'rce'            => ['action' => 'block', 'targets' => ['query', 'body', 'cookies', 'uri']],
            'lfi'            => ['action' => 'block', 'targets' => ['query', 'body', 'cookies', 'uri']],
            'path_traversal' => ['action' => 'block', 'targets' => ['uri', 'query', 'body', 'cookies']],
            'bad_bots'       => ['action' => 'challenge', 'targets' => []],
        ];

        $out = [];
        foreach ($definitions as $key => $def) {
            $isPattern = in_array($key, WafuRuleSuggestionService::PATTERN_MODULES, true);
            $isUri = !empty($def['is_uri']);
            $action = null;
            $targets = [];

            if (!empty($def['has_action'])) {
                $defaults = $moduleDefaults[$key] ?? ['action' => 'block', 'targets' => []];
                $action = (string) WafuSetting::get(
                    "mod_{$key}_action",
                    config("wafu.modules.{$key}.on_match", $defaults['action'])
                );
                if (!empty($def['has_targets'])) {
                    $targets = (array) WafuSetting::get(
                        "mod_{$key}_targets",
                        config("wafu.modules.{$key}.targets", $defaults['targets'])
                    );
                }
            }

            $builtinPatterns = [];
            if (!empty($def['pattern_set'])) {
                $builtinPatterns = $isUri ? $uriBaseRegex : (array) ($basePatterns[$def['pattern_set']] ?? []);
            }

            $remotePatternCount = 0;
            if (!empty($def['pattern_set'])) {
                if ($isUri) {
                    foreach ((array) ($remoteModules['uri_rules']['deny_regex'] ?? []) as $entry) {
                        if (is_string($entry) && ($entry[0] === '/' || $entry[0] === '#')) {
                            $remotePatternCount++;
                        } elseif (is_string($entry) && isset($remotePatterns[$entry]) && is_array($remotePatterns[$entry])) {
                            $remotePatternCount += count($remotePatterns[$entry]);
                        }
                    }
                } else {
                    $remotePatternCount = count((array) ($remotePatterns[$def['pattern_set']] ?? []));
                }
            }

            $builtinStates = $isPattern ? WafuService::getBuiltinRuleStates($key) : [];
            $builtinOverrideCount = 0;
            foreach ($builtinStates as $state) {
                if (!empty($state['disabled']) || !empty($state['modified'])) {
                    $builtinOverrideCount++;
                }
            }

            $row = [
                'key'                    => $key,
                'label'                  => trans('lavero-admin-wafu::wafu.' . $def['lang']),
                'description'            => trans('lavero-admin-wafu::wafu.' . $def['lang'] . '_desc'),
                'icon'                   => $def['icon'] ?? 'icon-shield-alt',
                'color'                  => $def['color'] ?? 'secondary',
                'enabled'                => WafuService::isModuleEnabled($key),
                'is_pattern'             => $isPattern,
                'is_uri'                 => $isUri,
                'has_action'             => !empty($def['has_action']),
                'has_targets'            => !empty($def['has_targets']),
                'action'                 => $action,
                'targets'                => $targets,
                'builtin_patterns'       => $builtinPatterns,
                'builtin_states'         => $builtinStates,
                'builtin_override_count' => $builtinOverrideCount,
                'builtin_count'          => count($builtinPatterns),
                'remote_count'           => $remotePatternCount,
                'remote_configured'      => isset($remoteModules[$key]),
                'custom_patterns'        => $isPattern && !$isUri ? WafuService::getCustomModulePatterns($key) : [],
                'custom_prefixes'        => $isUri ? WafuService::getCustomUriDenyPrefixes() : [],
                'custom_uri_patterns'    => $isUri ? WafuService::getCustomModulePatterns('uri_rules') : [],
                'builtin_prefixes'       => $isUri ? $uriBasePrefixes : [],
                'remote_prefixes'        => $isUri ? (array) ($remoteModules['uri_rules']['deny_prefix'] ?? []) : [],
            ];

            if (($def['threshold'] ?? null) === 'rate_limit') {
                $row['threshold'] = 'rate_limit';
                $row['limit'] = (int) WafuSetting::get('rate_limit_limit', config('wafu.modules.rate_limit.limit', 120));
                $row['interval'] = (int) WafuSetting::get('rate_limit_interval', config('wafu.modules.rate_limit.interval', 60));
                $row['key_by'] = (string) WafuSetting::get('rate_limit_key_by', config('wafu.modules.rate_limit.key_by', 'ip'));
                $row['action'] = (string) WafuSetting::get('rate_limit_action', config('wafu.modules.rate_limit.on_exceed', 'challenge'));
            } elseif (($def['threshold'] ?? null) === 'not_found') {
                $row['threshold'] = 'not_found';
                $row['limit'] = (int) WafuSetting::get('not_found_threshold', config('wafu.modules.not_found_abuse.threshold', 20));
                $row['interval'] = (int) WafuSetting::get('not_found_interval', config('wafu.modules.not_found_abuse.interval', 300));
                $row['key_by'] = (string) WafuSetting::get('not_found_key_by', config('wafu.modules.not_found_abuse.key_by', 'ip'));
                $row['action'] = (string) WafuSetting::get('not_found_action', config('wafu.modules.not_found_abuse.on_exceed', 'block'));
            } elseif ($key === 'method_allowlist') {
                $row['allow_methods'] = (array) config('wafu.modules.method_allowlist.allow', ['GET', 'POST', 'HEAD']);
            } elseif ($key === 'ip_blocklist') {
                $row['blocked_count'] = WafuService::tableExists('blocks_table', 'wafu_blocks')
                    ? (int) WafuBlock::query()->where('is_blocked', true)->count()
                    : 0;
            }

            $out[] = $row;
        }

        return $out;
    }

    /**
     * Build cached remote ruleset metadata for display in the Security Center.
     *
     * @return array<string, mixed>
     */
    protected function buildRemoteRulesInfo(): array
    {
        $snapshot = WafuService::remoteRulesSnapshot();
        $status = WafuService::remoteRulesStatus();
        $config = is_array($snapshot['config'] ?? null) ? $snapshot['config'] : [];
        $patterns = is_array($config['patterns'] ?? null) ? $config['patterns'] : [];
        $modules = is_array($config['modules'] ?? null) ? $config['modules'] : [];

        $patternCounts = [];
        foreach ($patterns as $name => $list) {
            if (is_array($list)) {
                $patternCounts[(string) $name] = count($list);
            }
        }

        $fetchedAt = (int) ($snapshot['fetched_at'] ?? 0);
        if ($fetchedAt <= 0 && !empty($status['fetched_at'])) {
            $fetchedAt = strtotime((string) $status['fetched_at']) ?: 0;
        }

        return [
            'available'       => $snapshot !== null,
            'enabled'         => !empty($status['enabled']),
            'endpoint'        => (string) ($status['endpoint'] ?? ''),
            'fetched_at'      => $fetchedAt > 0 ? date('Y-m-d H:i:s', $fetchedAt) : '',
            'ttl'             => (int) ($snapshot['ttl'] ?? $status['ttl'] ?? 0),
            'version'         => (string) ($snapshot['version'] ?? ''),
            'module_names'    => array_keys($modules),
            'pattern_counts'  => $patternCounts,
            'patterns'        => $patterns,
        ];
    }

    /**
     * Resolve a localized label for a WAF module identifier.
     *
     * @param string $module Module identifier.
     *
     * @return string
     */
    protected function moduleLabel(string $module): string
    {
        $keys = [
            'sql_injection'  => 'mod_sqli',
            'xss'            => 'mod_xss',
            'rce'            => 'mod_rce',
            'lfi'            => 'mod_lfi',
            'path_traversal' => 'mod_traversal',
            'bad_bots'       => 'mod_bad_bots',
            'ip_blocklist'   => 'mod_ip_blocklist',
            'rate_limit'     => 'mod_rate_limit',
            'not_found_abuse' => 'mod_not_found_abuse',
            'method_allowlist' => 'mod_method_allowlist',
            'uri_rules'      => 'mod_uri_rules',
        ];

        return isset($keys[$module])
            ? trans('lavero-admin-wafu::wafu.' . $keys[$module])
            : $module;
    }

    /**
     * Check whether the wafu_rule_suggestions migration has been run.
     *
     * @return bool
     */
    protected function suggestionsTableReady(): bool
    {
        return WafuService::tableExists('rule_suggestions_table', 'wafu_rule_suggestions');
    }
}
