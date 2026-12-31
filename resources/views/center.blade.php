@php
    $postureInfo = $posture['posture'] ?? ['score' => 0, 'level' => 'warning', 'badge' => 'warning', 'checks' => []];
    $totals = $posture['totals'] ?? [];
    $vectors = $posture['vectors'] ?? [];
    $hotspots = $posture['hotspots'] ?? [];
    $activeAttackers = $posture['active_attackers'] ?? [];
    $predictiveAlerts = $posture['predictive_alerts'] ?? [];
    $dryRunUrl = route('wafu.center.dry_run');
    $csrf = csrf_token();
@endphp

<div class="wafu-center d-flex flex-column gap-3" data-wafu-center-initialized="0" data-dry-run-url="{{ $dryRunUrl }}" data-csrf="{{ $csrf }}">
    {{-- Top Toolbar --}}
    <div class="la-toolbar d-flex flex-wrap align-items-center justify-content-between gap-2">
        <div class="la-segmented" role="group" aria-label="{{ trans('lavero-admin-wafu::wafu.time_window') }}">
            @foreach([1 => '24h', 7 => '7d', 30 => '30d'] as $d => $label)
                <a href="{{ route('wafu.center', ['days' => $d, 'status' => $statusFilter]) }}"
                   class="la-segmented__item {{ $days === $d ? 'is-active' : '' }}">
                    {{ $label }}
                </a>
            @endforeach
        </div>

        <div class="d-flex flex-wrap align-items-center gap-2">
            <form action="{{ route('wafu.center.predictive.toggle') }}" method="POST" class="d-inline-flex align-items-center gap-2">
                @csrf
                <input type="hidden" name="predictive_auto_block_enabled" value="{{ $predictiveAutoBlock ? '0' : '1' }}">
                <button type="submit" class="btn btn-sm {{ $predictiveAutoBlock ? 'btn-soft-warning' : 'btn-outline-secondary' }}">
                    <i class="icon-bolt me-1"></i>
                    {{ $predictiveAutoBlock ? trans('lavero-admin-wafu::wafu.predictive_mode_on') : trans('lavero-admin-wafu::wafu.predictive_mode_off') }}
                </button>
            </form>

            <form action="{{ route('wafu.center.analyze') }}" method="POST" class="d-inline">
                @csrf
                <input type="hidden" name="days" value="{{ $days }}">
                <button type="submit" class="btn btn-sm btn-primary">
                    <i class="icon-sync me-1"></i>{{ trans('lavero-admin-wafu::wafu.run_analysis') }}
                </button>
            </form>
        </div>
    </div>

    @if(!$suggestionsTableReady)
        <div class="alert alert-warning mb-0">
            <i class="icon-exclamation-triangle me-1"></i>
            {{ trans('lavero-admin-wafu::wafu.migrations_required_msg') }}
        </div>
    @endif

    {{-- KPI Row --}}
    <div class="row g-3">
        <div class="col-6 col-xl-3">
            <div class="card la-kpi h-100">
                <div class="card-body d-flex align-items-center justify-content-between gap-2">
                    <div>
                        <div class="text-muted small">{{ trans('lavero-admin-wafu::wafu.posture_score') }}</div>
                        <div class="fs-3 fw-bold la-tabular">{{ $postureInfo['score'] }}<span class="fs-6 text-muted fw-normal"> / 100</span></div>
                        <div class="small">
                            <span class="la-badge la-badge--{{ $postureInfo['badge'] }}">{{ trans('lavero-admin-wafu::wafu.posture_' . $postureInfo['level']) }}</span>
                        </div>
                    </div>
                    <div class="la-kpi-icon">
                        <i class="icon-shield-alt"></i>
                    </div>
                </div>
            </div>
        </div>

        <div class="col-6 col-xl-3">
            <div class="card la-kpi h-100">
                <div class="card-body d-flex align-items-center justify-content-between gap-2">
                    <div>
                        <div class="text-muted small">{{ trans('lavero-admin-wafu::wafu.attacks_in_period', ['days' => $days]) }}</div>
                        <div class="fs-3 fw-bold la-tabular">{{ $totals['events'] ?? 0 }}</div>
                        <div class="small text-muted">
                            {{ trans('lavero-admin-wafu::wafu.unique_ips') }}: {{ $totals['unique_ips'] ?? 0 }}
                        </div>
                    </div>
                    <div class="la-kpi-icon">
                        <i class="icon-bolt"></i>
                    </div>
                </div>
            </div>
        </div>

        <div class="col-6 col-xl-3">
            <div class="card la-kpi h-100">
                <div class="card-body d-flex align-items-center justify-content-between gap-2">
                    <div>
                        <div class="text-muted small">{{ trans('lavero-admin-wafu::wafu.active_blocks') }}</div>
                        <div class="fs-3 fw-bold la-tabular">{{ $totals['active_blocks'] ?? 0 }}</div>
                        <div class="small">
                            <a href="{{ admin_url('wafu/blocks') }}" class="text-decoration-none">{{ trans('lavero-admin-wafu::wafu.blocks') }}</a>
                        </div>
                    </div>
                    <div class="la-kpi-icon">
                        <i class="icon-ban"></i>
                    </div>
                </div>
            </div>
        </div>

        <div class="col-6 col-xl-3">
            <div class="card la-kpi h-100">
                <div class="card-body d-flex align-items-center justify-content-between gap-2">
                    <div>
                        <div class="text-muted small">{{ trans('lavero-admin-wafu::wafu.pending_suggestions') }}</div>
                        <div class="fs-3 fw-bold la-tabular">{{ $counts['pending'] ?? 0 }}</div>
                        <div class="small text-muted">
                            {{ trans('lavero-admin-wafu::wafu.applied') }}: {{ $counts['applied'] ?? 0 }}
                        </div>
                    </div>
                    <div class="la-kpi-icon">
                        <i class="icon-lightbulb"></i>
                    </div>
                </div>
            </div>
        </div>
    </div>

    {{-- Predictive Early Warning Alerts --}}
    @if(!empty($predictiveAlerts))
        <div class="card">
            <div class="card-header d-flex align-items-center justify-content-between">
                <h6 class="mb-0 fw-semibold">
                    <i class="icon-exclamation-triangle me-1"></i>{{ trans('lavero-admin-wafu::wafu.predictive_alerts') }}
                </h6>
                <span class="la-badge la-badge--danger">{{ count($predictiveAlerts) }}</span>
            </div>
            <div class="card-body d-flex flex-column gap-2">
                @foreach($predictiveAlerts as $alert)
                    <div class="d-flex flex-wrap align-items-center justify-content-between gap-3 p-3 rounded wafu-subtle-box">
                        <div>
                            <div class="d-flex flex-wrap align-items-center gap-2">
                                <span class="la-badge la-badge--{{ $alert['severity'] === 'critical' ? 'danger' : 'warning' }}">
                                    {{ trans('lavero-admin-wafu::wafu.severity_' . $alert['severity']) }}
                                </span>
                                <span class="fw-semibold">
                                    {{ $alert['type'] === 'subnet_wave' ? trans('lavero-admin-wafu::wafu.alert_subnet_wave') : trans('lavero-admin-wafu::wafu.alert_recon_exploit') }}
                                </span>
                                <code class="la-code">{{ $alert['target'] }}</code>
                                <span class="text-muted small la-tabular">Risk: {{ $alert['risk_score'] }}/100</span>
                            </div>
                            <div class="text-muted small mt-1">
                                @if($alert['type'] === 'subnet_wave')
                                    {{ trans('lavero-admin-wafu::wafu.alert_subnet_wave_desc', ['count' => $alert['count']]) }}
                                @else
                                    {{ trans('lavero-admin-wafu::wafu.alert_recon_exploit_desc', ['modules' => implode(', ', $alert['modules'])]) }}
                                @endif
                            </div>
                        </div>
                        <div>
                            @if($alert['type'] === 'subnet_wave')
                                <form action="{{ route('wafu.center.subnet.block') }}" method="POST" class="d-inline">
                                    @csrf
                                    <input type="hidden" name="subnet" value="{{ $alert['target'] }}">
                                    <input type="hidden" name="reason" value="Predictive subnet wave block ({{ $alert['count'] }} IPs)">
                                    <button type="submit" class="btn btn-sm btn-soft-danger">
                                        <i class="icon-ban me-1"></i>{{ trans('lavero-admin-wafu::wafu.block_subnet') }}
                                    </button>
                                </form>
                            @else
                                <form action="{{ route('wafu.ip.toggle') }}" method="POST" class="d-inline">
                                    @csrf
                                    <input type="hidden" name="ip" value="{{ $alert['target'] }}">
                                    <input type="hidden" name="reason" value="Predictive block: recon-to-exploit chain">
                                    <button type="submit" class="btn btn-sm btn-soft-danger">
                                        <i class="icon-ban me-1"></i>{{ trans('lavero-admin-wafu::wafu.block_ip') }}
                                    </button>
                                </form>
                            @endif
                        </div>
                    </div>
                @endforeach
            </div>
        </div>
    @endif

    {{-- Attack Vectors & Hotspots --}}
    <div class="row g-3">
        <div class="col-lg-5">
            <div class="card h-100">
                <div class="card-header">
                    <h6 class="mb-0 fw-semibold">{{ trans('lavero-admin-wafu::wafu.attack_vectors') }}</h6>
                </div>
                <div class="card-body">
                    @if(empty($vectors))
                        <div class="la-empty py-4 text-center text-muted">{{ trans('lavero-admin-wafu::wafu.no_data') }}</div>
                    @else
                        <div class="d-flex flex-column gap-3">
                            @foreach($vectors as $vec)
                                <div>
                                    <div class="d-flex justify-content-between align-items-center mb-1 small">
                                        <code class="la-code">{{ $vec['module'] }}</code>
                                        <span class="la-tabular text-muted">{{ $vec['count'] }} ({{ $vec['percent'] }}%)</span>
                                    </div>
                                    <div class="progress wafu-progress">
                                        <div class="progress-bar bg-{{ in_array($vec['module'], ['rce', 'sql_injection', 'lfi'], true) ? 'danger' : (in_array($vec['module'], ['xss', 'path_traversal'], true) ? 'warning' : 'info') }}"
                                             role="progressbar"
                                             style="width: {{ max(3, $vec['percent']) }}%"></div>
                                    </div>
                                </div>
                            @endforeach
                        </div>
                    @endif
                </div>
            </div>
        </div>

        <div class="col-lg-7">
            <div class="card h-100">
                <div class="card-header">
                    <h6 class="mb-0 fw-semibold">{{ trans('lavero-admin-wafu::wafu.hotspot_endpoints') }}</h6>
                </div>
                <div class="card-body p-0">
                    @if(empty($hotspots))
                        <div class="la-empty py-4 text-center text-muted">{{ trans('lavero-admin-wafu::wafu.no_data') }}</div>
                    @else
                        <div class="table-responsive">
                            <table class="table table-hover align-middle mb-0">
                                <thead>
                                    <tr>
                                        <th class="ps-3">{{ trans('lavero-admin-wafu::wafu.uri') }}</th>
                                        <th>{{ trans('lavero-admin-wafu::wafu.module') }}</th>
                                        <th class="text-end">{{ trans('lavero-admin-wafu::wafu.unique_ips') }}</th>
                                        <th class="text-end pe-3">{{ trans('lavero-admin-wafu::wafu.hits') }}</th>
                                    </tr>
                                </thead>
                                <tbody>
                                    @foreach($hotspots as $spot)
                                        <tr>
                                            <td class="ps-3 text-break"><code class="la-code">{{ $spot['uri'] }}</code></td>
                                            <td><span class="la-badge la-badge--secondary">{{ $spot['primary_module'] }}</span></td>
                                            <td class="text-end la-tabular">{{ $spot['unique_ips'] }}</td>
                                            <td class="text-end pe-3 la-tabular">{{ $spot['count'] }}</td>
                                        </tr>
                                    @endforeach
                                </tbody>
                            </table>
                        </div>
                    @endif
                </div>
            </div>
        </div>
    </div>

    {{-- Rule Suggestions Queue --}}
    <div class="card">
        <div class="card-header d-flex flex-wrap align-items-center justify-content-between gap-2">
            <h6 class="mb-0 fw-semibold">
                <i class="icon-lightbulb me-1"></i>{{ trans('lavero-admin-wafu::wafu.suggestions_queue') }}
            </h6>
            <div class="la-segmented" role="group">
                @foreach(['pending' => 'status_pending', 'applied' => 'status_applied', 'dismissed' => 'status_dismissed', 'all' => 'status_all'] as $st => $langKey)
                    <a href="{{ route('wafu.center', ['days' => $days, 'status' => $st]) }}"
                       class="la-segmented__item {{ $statusFilter === $st ? 'is-active' : '' }}">
                        {{ trans('lavero-admin-wafu::wafu.' . $langKey) }}
                        @if(isset($counts[$st]))
                            <span class="ms-1 text-muted">{{ $counts[$st] }}</span>
                        @endif
                    </a>
                @endforeach
            </div>
        </div>
        <div class="card-body">
            @if($suggestions->isEmpty())
                <div class="la-empty py-4 text-center text-muted">
                    <i class="icon-check-circle fs-3 d-block mb-2"></i>
                    {{ trans('lavero-admin-wafu::wafu.no_suggestions') }}
                </div>
            @else
                <div class="d-flex flex-column gap-3">
                    @foreach($suggestions as $sug)
                        <div class="p-3 rounded wafu-subtle-box" data-suggestion-id="{{ $sug->id }}">
                            <div class="d-flex flex-wrap align-items-start justify-content-between gap-3">
                                <div class="d-flex flex-column gap-1 flex-grow-1">
                                    <div class="d-flex flex-wrap align-items-center gap-2">
                                        <span class="la-badge la-badge--{{ $sug->severity === 'critical' ? 'danger' : ($sug->severity === 'high' ? 'warning' : ($sug->severity === 'medium' ? 'info' : 'secondary')) }}">
                                            {{ trans('lavero-admin-wafu::wafu.severity_' . $sug->severity) }}
                                        </span>
                                        <span class="la-badge la-badge--secondary">{{ $sug->type }}</span>
                                        @if($sug->module)
                                            <code class="la-code">{{ $sug->module }}</code>
                                        @endif
                                        <span class="small text-muted la-tabular">
                                            {{ trans('lavero-admin-wafu::wafu.confidence') }}: {{ $sug->confidence }}%
                                            &middot; {{ trans('lavero-admin-wafu::wafu.evidence') }}: {{ $sug->evidence_count }}
                                        </span>
                                    </div>
                                    <div class="fw-semibold">{{ $sug->title }}</div>
                                    <div class="text-muted small">{{ $sug->rationale }}</div>
                                    <div class="mt-1">
                                        <code class="la-code text-break">{{ $sug->rule_value }}</code>
                                    </div>
                                </div>

                                <div class="d-flex flex-wrap align-items-center gap-2">
                                    @if(in_array($sug->type, ['custom_pattern', 'uri_deny_prefix', 'bad_bot_ua', 'ip_block', 'cidr_block'], true))
                                        <button type="button"
                                                class="btn btn-sm btn-outline-secondary wafu-dry-run-btn"
                                                data-type="{{ $sug->type }}"
                                                data-module="{{ $sug->module }}"
                                                data-value="{{ $sug->rule_value }}">
                                            <i class="icon-search me-1"></i>{{ trans('lavero-admin-wafu::wafu.dry_run') }}
                                        </button>
                                    @endif

                                    @if($sug->status === 'pending')
                                        @if($sug->type !== 'false_positive_review')
                                            <form action="{{ route('wafu.center.suggestion.apply', $sug->id) }}" method="POST" class="d-inline">
                                                @csrf
                                                <button type="submit" class="btn btn-sm btn-primary">
                                                    <i class="icon-check me-1"></i>{{ trans('lavero-admin-wafu::wafu.apply_rule') }}
                                                </button>
                                            </form>
                                        @endif
                                        <form action="{{ route('wafu.center.suggestion.dismiss', $sug->id) }}" method="POST" class="d-inline">
                                            @csrf
                                            <button type="submit" class="btn btn-sm btn-outline-secondary">
                                                {{ trans('lavero-admin-wafu::wafu.dismiss') }}
                                            </button>
                                        </form>
                                    @else
                                        <span class="la-pill la-pill--{{ $sug->status === 'applied' ? 'success' : 'secondary' }}">
                                            {{ trans('lavero-admin-wafu::wafu.status_' . $sug->status) }}
                                        </span>
                                    @endif
                                </div>
                            </div>
                            <div class="wafu-dry-run-output mt-2 d-none small"></div>
                        </div>
                    @endforeach
                </div>
            @endif
        </div>
    </div>

    {{-- Visual Rule Builder --}}
    <div class="card">
        <div class="card-header">
            <h6 class="mb-0 fw-semibold">
                <i class="icon-plus-circle me-1"></i>{{ trans('lavero-admin-wafu::wafu.rule_builder_title') }}
            </h6>
        </div>
        <div class="card-body">
            <form action="{{ route('wafu.center.rules.store') }}" method="POST" id="wafu-rule-builder-form" class="row g-3">
                @csrf
                <div class="col-md-3">
                    <label class="form-label small fw-medium">{{ trans('lavero-admin-wafu::wafu.module') }}</label>
                    <select name="module" class="form-select form-select-sm">
                        @foreach($patternModules as $mod)
                            <option value="{{ $mod }}">{{ $mod }}</option>
                        @endforeach
                    </select>
                </div>
                <div class="col-md-3">
                    <label class="form-label small fw-medium">{{ trans('lavero-admin-wafu::wafu.match_type') }}</label>
                    <select name="match_type" class="form-select form-select-sm">
                        <option value="contains">{{ trans('lavero-admin-wafu::wafu.match_contains') }}</option>
                        <option value="prefix">{{ trans('lavero-admin-wafu::wafu.match_prefix') }}</option>
                        <option value="exact">{{ trans('lavero-admin-wafu::wafu.match_exact') }}</option>
                        <option value="regex">{{ trans('lavero-admin-wafu::wafu.match_regex') }}</option>
                    </select>
                </div>
                <div class="col-md-6">
                    <label class="form-label small fw-medium">{{ trans('lavero-admin-wafu::wafu.rule_value') }}</label>
                    <input type="text" name="value" class="form-control form-control-sm font-monospace" placeholder="/wp-login.php or sqlmap" required>
                </div>
                <div class="col-md-8">
                    <label class="form-label small fw-medium">{{ trans('lavero-admin-wafu::wafu.rule_title_optional') }}</label>
                    <input type="text" name="title" class="form-control form-control-sm" placeholder="{{ trans('lavero-admin-wafu::wafu.rule_title_placeholder') }}">
                </div>
                <div class="col-md-4 d-flex align-items-end gap-2">
                    <button type="button" class="btn btn-sm btn-outline-secondary" id="wafu-builder-dry-run">
                        <i class="icon-search me-1"></i>{{ trans('lavero-admin-wafu::wafu.dry_run') }}
                    </button>
                    <button type="submit" class="btn btn-sm btn-primary">
                        <i class="icon-plus me-1"></i>{{ trans('lavero-admin-wafu::wafu.create_rule') }}
                    </button>
                </div>
                <div class="col-12">
                    <div id="wafu-builder-dry-run-output" class="d-none small"></div>
                </div>
            </form>
        </div>
    </div>

    {{-- Active Unblocked Attackers --}}
    @if(!empty($activeAttackers))
        <div class="card">
            <div class="card-header">
                <h6 class="mb-0 fw-semibold">{{ trans('lavero-admin-wafu::wafu.active_unblocked_attackers') }}</h6>
            </div>
            <div class="card-body p-0">
                <div class="table-responsive">
                    <table class="table table-hover align-middle mb-0">
                        <thead>
                            <tr>
                                <th class="ps-3">{{ trans('lavero-admin-wafu::wafu.ip') }}</th>
                                <th>{{ trans('lavero-admin-wafu::wafu.risk_score') }}</th>
                                <th>{{ trans('lavero-admin-wafu::wafu.attack_vectors') }}</th>
                                <th class="text-end">{{ trans('lavero-admin-wafu::wafu.hits') }}</th>
                                <th class="text-end pe-3">{{ trans('lavero-admin-wafu::wafu.action') }}</th>
                            </tr>
                        </thead>
                        <tbody>
                            @foreach($activeAttackers as $attacker)
                                <tr>
                                    <td class="ps-3">
                                        <code class="la-code">{{ $attacker['ip'] }}</code>
                                        @if($attacker['has_pre_exploit'])
                                            <span class="la-badge la-badge--danger ms-1">Pre-Exploit</span>
                                        @endif
                                    </td>
                                    <td>
                                        <span class="la-badge la-badge--{{ $attacker['risk_level'] === 'critical' ? 'danger' : ($attacker['risk_level'] === 'high' ? 'warning' : 'info') }} la-tabular">
                                            {{ $attacker['risk_score'] }}/100
                                        </span>
                                    </td>
                                    <td class="small">{{ implode(', ', $attacker['modules']) }}</td>
                                    <td class="text-end la-tabular">{{ $attacker['events'] }}</td>
                                    <td class="text-end pe-3">
                                        <form action="{{ route('wafu.ip.toggle') }}" method="POST" class="d-inline">
                                            @csrf
                                            <input type="hidden" name="ip" value="{{ $attacker['ip'] }}">
                                            <input type="hidden" name="reason" value="Blocked from Security Center (Risk {{ $attacker['risk_score'] }})">
                                            <button type="submit" class="btn btn-sm btn-soft-danger">
                                                <i class="icon-ban me-1"></i>{{ trans('lavero-admin-wafu::wafu.block') }}
                                            </button>
                                        </form>
                                    </td>
                                </tr>
                            @endforeach
                        </tbody>
                    </table>
                </div>
            </div>
        </div>
    @endif
</div>

<style>
.wafu-center .wafu-progress {
    height: 8px;
    background-color: var(--la-surface-subtle);
    border-radius: var(--la-radius-pill);
}
.wafu-center .wafu-subtle-box {
    background-color: var(--la-surface-subtle);
    border: 1px solid var(--la-border);
}
@media (max-width: 767.98px) {
    .wafu-center .card-body {
        padding: var(--la-space-3);
    }
}
</style>

<script>
(function () {
    function renderDryRun(target, data) {
        target.classList.remove('d-none');
        if (!data.ok) {
            target.innerHTML = '<div class="alert alert-danger py-2 px-3 mb-0">' + (data.error || 'Error') + '</div>';
            return;
        }
        var html = '<div class="alert alert-info py-2 px-3 mb-0">' +
            '<strong>{{ trans('lavero-admin-wafu::wafu.dry_run_result') }}:</strong> ' +
            data.matched_events + ' {{ trans('lavero-admin-wafu::wafu.matched_events') }}, ' +
            data.unique_ips + ' {{ trans('lavero-admin-wafu::wafu.unique_ips') }}</div>';
        target.innerHTML = html;
    }

    function runDryRun(url, csrf, payload, outputEl) {
        outputEl.classList.remove('d-none');
        outputEl.innerHTML = '<span class="text-muted">{{ trans('lavero-admin-wafu::wafu.checking') }}...</span>';
        fetch(url, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'X-CSRF-TOKEN': csrf,
                'Accept': 'application/json'
            },
            body: JSON.stringify(payload)
        })
            .then(function (res) { return res.json(); })
            .then(function (data) { renderDryRun(outputEl, data); })
            .catch(function () {
                renderDryRun(outputEl, { ok: false, error: 'Request failed.' });
            });
    }

    function initWafuCenter() {
        document.querySelectorAll('.wafu-center[data-wafu-center-initialized="0"]').forEach(function (root) {
            root.setAttribute('data-wafu-center-initialized', '1');
            var url = root.getAttribute('data-dry-run-url');
            var csrf = root.getAttribute('data-csrf');

            root.querySelectorAll('.wafu-dry-run-btn').forEach(function (btn) {
                btn.addEventListener('click', function () {
                    var box = btn.closest('[data-suggestion-id]');
                    var out = box ? box.querySelector('.wafu-dry-run-output') : null;
                    if (!out) return;
                    runDryRun(url, csrf, {
                        type: btn.getAttribute('data-type'),
                        module: btn.getAttribute('data-module'),
                        rule_value: btn.getAttribute('data-value'),
                        days: 30
                    }, out);
                });
            });

            var builderBtn = root.querySelector('#wafu-builder-dry-run');
            var builderForm = root.querySelector('#wafu-rule-builder-form');
            var builderOut = root.querySelector('#wafu-builder-dry-run-output');
            if (builderBtn && builderForm && builderOut) {
                builderBtn.addEventListener('click', function () {
                    var mod = builderForm.querySelector('[name="module"]').value;
                    var matchType = builderForm.querySelector('[name="match_type"]').value;
                    var val = builderForm.querySelector('[name="value"]').value;
                    runDryRun(url, csrf, {
                        type: mod === 'uri_rules' && matchType === 'prefix' ? 'uri_deny_prefix' : 'custom_pattern',
                        module: mod,
                        match_type: matchType,
                        rule_value: val,
                        days: 30
                    }, builderOut);
                });
            }
        });
    }

    initWafuCenter();
    if (!window.__wafuCenterPjaxBound) {
        window.__wafuCenterPjaxBound = true;
        document.addEventListener('pjax:complete', initWafuCenter);
        document.addEventListener('pjax:end', initWafuCenter);
    }
})();
</script>
