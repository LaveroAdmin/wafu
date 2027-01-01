@php
    $postureInfo = $posture['posture'] ?? ['score' => 0, 'level' => 'warning', 'badge' => 'warning', 'checks' => []];
    $totals = $posture['totals'] ?? [];
    $timeline = $posture['timeline'] ?? [];
    $vectors = $posture['vectors'] ?? [];
    $hotspots = $posture['hotspots'] ?? [];
    $activeAttackers = $posture['active_attackers'] ?? [];
    $predictiveAlerts = $posture['predictive_alerts'] ?? [];
    $checks = $postureInfo['checks'] ?? [];
    $dryRunUrl = route('wafu.center.dry_run');
    $csrf = csrf_token();
    $targets = ['query', 'body', 'cookies', 'uri', 'headers'];
    $actions = ['block', 'challenge', 'log'];
    $statusLabels = ['pending' => 'status_pending', 'applied' => 'status_applied', 'dismissed' => 'status_dismissed'];
    $builderData = [
        'modules' => $builderModules,
    ];
    $builderJson = json_encode($builderData, JSON_HEX_TAG | JSON_HEX_APOS | JSON_HEX_AMP | JSON_HEX_QUOT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    $activeTab = $activeTab ?? 'overview';
    $severityFilter = $severityFilter ?? 'all';
    $safePendingCount = (int) ($safePendingCount ?? 0);
    $hasTimelineActivity = collect($timeline)->contains(static fn ($b) => (int) ($b['count'] ?? 0) > 0);
@endphp

<div class="wafu-center d-flex flex-column gap-3"
     data-wafu-center-initialized="0"
     data-active-tab="{{ $activeTab }}"
     data-dry-run-url="{{ $dryRunUrl }}"
     data-csrf="{{ $csrf }}"
     data-request-failed="{{ trans('lavero-admin-wafu::wafu.request_failed') }}"
     data-checking="{{ trans('lavero-admin-wafu::wafu.checking') }}"
     data-dry-run-result="{{ trans('lavero-admin-wafu::wafu.dry_run_result') }}"
     data-matched-events="{{ trans('lavero-admin-wafu::wafu.matched_events') }}"
     data-unique-ips="{{ trans('lavero-admin-wafu::wafu.unique_ips') }}"
     data-dry-run-failed="{{ trans('lavero-admin-wafu::wafu.dry_run_failed') }}"
     data-dry-run-samples="{{ trans('lavero-admin-wafu::wafu.dry_run_samples') }}"
     data-dry-run-samples-empty="{{ trans('lavero-admin-wafu::wafu.dry_run_no_samples') }}"
     data-builder-live-valid="{{ trans('lavero-admin-wafu::wafu.builder_live_valid') }}"
     data-builder-live-invalid="{{ trans('lavero-admin-wafu::wafu.builder_live_invalid') }}"
     data-builder-prefix-preview="{{ trans('lavero-admin-wafu::wafu.builder_prefix_preview', ['prefix' => '__PREFIX__']) }}"
     data-builder-regex-preview="{{ trans('lavero-admin-wafu::wafu.builder_regex_preview') }}"
     data-builder-invalid-value="{{ trans('lavero-admin-wafu::wafu.builder_invalid_value') }}"
     data-builder-examples="{{ trans('lavero-admin-wafu::wafu.builder_examples') }}">

    {{-- Top Toolbar --}}
    <div class="la-toolbar mb-0">
        <div class="la-toolbar-group">
            <div class="la-segmented" role="group" aria-label="{{ trans('lavero-admin-wafu::wafu.time_window') }}">
                @foreach([1 => '24h', 7 => '7d', 30 => '30d'] as $d => $label)
                    <a href="{{ route('wafu.center', ['days' => $d, 'status' => $statusFilter, 'severity' => $severityFilter, 'tab' => $activeTab]) }}"
                       class="la-segmented__item {{ $days === $d ? 'is-active' : '' }}">
                        {{ $label }}
                    </a>
                @endforeach
            </div>
        </div>

        <div class="la-toolbar-group">
            <form action="{{ route('wafu.center.predictive.toggle') }}" method="POST" class="d-inline">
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
        <div class="wafu-callout wafu-callout--warning">
            <i class="icon-exclamation-triangle me-2"></i>
            <span>{{ trans('lavero-admin-wafu::wafu.migrations_required_msg') }}</span>
        </div>
    @endif

    {{-- KPI Row --}}
    <div class="row g-3">
        <div class="col-6 col-xl-3">
            <div class="la-kpi">
                <div class="la-kpi__top">
                    <span class="la-kpi__label">{{ trans('lavero-admin-wafu::wafu.posture_score') }}</span>
                    <div class="la-kpi-icon la-kpi-icon--{{ $postureInfo['badge'] === 'success' ? 'success' : ($postureInfo['badge'] === 'danger' ? 'danger' : ($postureInfo['badge'] === 'warning' ? 'warning' : 'info')) }}">
                        <i class="icon-shield-alt"></i>
                    </div>
                </div>
                <div class="la-kpi__value">{{ $postureInfo['score'] }}<span class="fs-6 text-muted fw-normal"> / 100</span></div>
                <div class="la-kpi__meta">
                    <span class="la-badge la-badge--{{ $postureInfo['badge'] }}">{{ trans('lavero-admin-wafu::wafu.posture_' . $postureInfo['level']) }}</span>
                </div>
            </div>
        </div>

        <div class="col-6 col-xl-3">
            <div class="la-kpi">
                <div class="la-kpi__top">
                    <span class="la-kpi__label">{{ trans('lavero-admin-wafu::wafu.attacks_in_period', ['days' => $days]) }}</span>
                    <div class="la-kpi-icon la-kpi-icon--warning">
                        <i class="icon-bolt"></i>
                    </div>
                </div>
                <div class="la-kpi__value">{{ $totals['events'] ?? 0 }}</div>
                <div class="la-kpi__meta">
                    {{ trans('lavero-admin-wafu::wafu.unique_ips') }}: {{ $totals['unique_ips'] ?? 0 }}
                </div>
            </div>
        </div>

        <div class="col-6 col-xl-3">
            <div class="la-kpi">
                <div class="la-kpi__top">
                    <span class="la-kpi__label">{{ trans('lavero-admin-wafu::wafu.active_blocks') }}</span>
                    <div class="la-kpi-icon la-kpi-icon--danger">
                        <i class="icon-ban"></i>
                    </div>
                </div>
                <div class="la-kpi__value">{{ $totals['active_blocks'] ?? 0 }}</div>
                <div class="la-kpi__meta">
                    <a href="{{ admin_url('wafu/blocks') }}" class="text-decoration-none">{{ trans('lavero-admin-wafu::wafu.blocks') }}</a>
                </div>
            </div>
        </div>

        <div class="col-6 col-xl-3">
            <div class="la-kpi">
                <div class="la-kpi__top">
                    <span class="la-kpi__label">{{ trans('lavero-admin-wafu::wafu.pending_suggestions') }}</span>
                    <div class="la-kpi-icon la-kpi-icon--primary">
                        <i class="icon-lightbulb"></i>
                    </div>
                </div>
                <div class="la-kpi__value">{{ $counts['pending'] ?? 0 }}</div>
                <div class="la-kpi__meta">
                    {{ trans('lavero-admin-wafu::wafu.applied') }}: {{ $counts['applied'] ?? 0 }}
                </div>
            </div>
        </div>
    </div>

    {{-- Section Subnavigation --}}
    <nav class="la-subnav mb-0" role="tablist" aria-label="{{ trans('lavero-admin-wafu::wafu.security_center') }}">
        <button type="button"
                class="la-subnav__item {{ $activeTab === 'overview' ? 'is-active' : '' }}"
                data-center-tab="overview"
                role="tab"
                aria-selected="{{ $activeTab === 'overview' ? 'true' : 'false' }}">
            <i class="icon-chart-line"></i>
            <span>{{ trans('lavero-admin-wafu::wafu.tab_overview') }}</span>
        </button>
        <button type="button"
                class="la-subnav__item {{ $activeTab === 'suggestions' ? 'is-active' : '' }}"
                data-center-tab="suggestions"
                role="tab"
                aria-selected="{{ $activeTab === 'suggestions' ? 'true' : 'false' }}">
            <i class="icon-lightbulb"></i>
            <span>{{ trans('lavero-admin-wafu::wafu.tab_suggestions') }}</span>
            @if(($counts['pending'] ?? 0) > 0)
                <span class="la-badge la-badge--warning la-tabular">{{ $counts['pending'] }}</span>
            @endif
        </button>
        <button type="button"
                class="la-subnav__item {{ $activeTab === 'rules' ? 'is-active' : '' }}"
                data-center-tab="rules"
                role="tab"
                aria-selected="{{ $activeTab === 'rules' ? 'true' : 'false' }}">
            <i class="icon-sliders-h"></i>
            <span>{{ trans('lavero-admin-wafu::wafu.tab_rules') }}</span>
            <span class="la-badge la-badge--neutral la-tabular">{{ count($rulesData) }}</span>
        </button>
        <button type="button"
                class="la-subnav__item {{ $activeTab === 'remote' ? 'is-active' : '' }}"
                data-center-tab="remote"
                role="tab"
                aria-selected="{{ $activeTab === 'remote' ? 'true' : 'false' }}">
            <i class="icon-cloud-download-alt"></i>
            <span>{{ trans('lavero-admin-wafu::wafu.tab_remote') }}</span>
        </button>
    </nav>

    {{-- Workspace: Overview --}}
    <div class="d-flex flex-column gap-3 {{ $activeTab === 'overview' ? '' : 'd-none' }}" data-center-panel="overview">
        {{-- Security Posture Checks --}}
        @if(!empty($checks))
            <div class="card">
                <div class="card-header">
                    <h6 class="mb-0 fw-semibold">
                        <i class="icon-clipboard-check me-1"></i>{{ trans('lavero-admin-wafu::wafu.checks_title') }}
                    </h6>
                </div>
                <div class="card-body">
                    <div class="row g-2">
                        @foreach($checks as $check)
                            @php
                                $checkKey = (string) ($check['key'] ?? '');
                                $checkOk = !empty($check['ok']);
                                $checkTitle = trans('lavero-admin-wafu::wafu.check_' . $checkKey);
                                $params = [];
                                $detail = (string) ($check['detail'] ?? '');
                                if ($checkKey === 'critical_modules' && $detail !== '') {
                                    $moduleNames = [];
                                    foreach (array_filter(array_map('trim', explode(',', $detail))) as $disabledModule) {
                                        $moduleNames[] = $moduleLabels[$disabledModule] ?? $disabledModule;
                                    }
                                    $params['modules'] = implode(', ', $moduleNames);
                                } elseif ($detail !== '') {
                                    $params['count'] = $detail;
                                }
                                $checkMessage = trans('lavero-admin-wafu::wafu.check_' . $checkKey . ($checkOk ? '_ok' : '_fail'), $params);
                            @endphp
                            <div class="col-md-6 col-xl-4">
                                <div class="d-flex align-items-start gap-2 p-3 rounded wafu-subtle-box h-100">
                                    <i class="icon-{{ $checkOk ? 'check-circle text-success' : 'exclamation-circle text-danger' }} mt-1 flex-shrink-0"></i>
                                    <div class="flex-grow-1 min-w-0">
                                        <div class="d-flex flex-wrap align-items-center justify-content-between gap-2">
                                            <span class="fw-semibold small">{{ $checkTitle }}</span>
                                            <span class="la-badge la-badge--{{ $checkOk ? 'success' : 'danger' }}">
                                                {{ trans('lavero-admin-wafu::wafu.' . ($checkOk ? 'check_ok' : 'check_failed')) }}
                                            </span>
                                        </div>
                                        <div class="text-muted small mt-1">{{ $checkMessage }}</div>
                                    </div>
                                </div>
                            </div>
                        @endforeach
                    </div>
                </div>
            </div>
        @endif

        {{-- Attack Activity Timeline --}}
        <div class="card">
            <div class="card-header d-flex flex-wrap align-items-center justify-content-between gap-2">
                <h6 class="mb-0 fw-semibold">
                    <i class="icon-chart-bar me-1"></i>{{ trans('lavero-admin-wafu::wafu.activity_trend') }}
                </h6>
                <span class="la-badge la-badge--neutral la-tabular">{{ $totals['events'] ?? 0 }}</span>
            </div>
            <div class="card-body">
                @if(!$hasTimelineActivity)
                    <div class="la-empty py-3">
                        <div class="la-empty__icon"><i class="icon-chart-bar"></i></div>
                        <div class="la-empty__title">{{ trans('lavero-admin-wafu::wafu.no_data') }}</div>
                    </div>
                @else
                    <div class="wafu-timeline" role="img" aria-label="{{ trans('lavero-admin-wafu::wafu.activity_trend') }}">
                        @foreach($timeline as $bucket)
                            @php
                                $barHeight = $bucket['count'] > 0 ? max(8, (float) $bucket['percent']) : 2;
                            @endphp
                            <div class="wafu-timeline__col" title="{{ $bucket['label'] }}: {{ $bucket['count'] }}">
                                <div class="wafu-timeline__track">
                                    <div class="wafu-timeline__bar {{ $bucket['count'] > 0 ? 'has-value' : '' }}" style="height: {{ $barHeight }}%"></div>
                                </div>
                                <span class="wafu-timeline__label la-tabular">{{ $bucket['label'] }}</span>
                            </div>
                        @endforeach
                    </div>
                @endif
            </div>
        </div>

        {{-- Predictive Early Warning Alerts --}}
        @if(!empty($predictiveAlerts))
            <div class="card">
                <div class="card-header d-flex align-items-center justify-content-between">
                    <h6 class="mb-0 fw-semibold">
                        <i class="icon-exclamation-triangle me-1"></i>{{ trans('lavero-admin-wafu::wafu.predictive_alerts') }}
                    </h6>
                    <span class="la-badge la-badge--danger la-tabular">{{ count($predictiveAlerts) }}</span>
                </div>
                <div class="card-body d-flex flex-column gap-2">
                    @foreach($predictiveAlerts as $alert)
                        @php
                            $alertType = (string) ($alert['type'] ?? 'recon_to_exploit');
                            $alertTitle = match ($alertType) {
                                'subnet_wave'  => trans('lavero-admin-wafu::wafu.alert_subnet_wave'),
                                'burst_attack' => trans('lavero-admin-wafu::wafu.alert_burst_attack'),
                                default        => trans('lavero-admin-wafu::wafu.alert_recon_exploit'),
                            };
                        @endphp
                        <div class="d-flex flex-wrap align-items-center justify-content-between gap-3 p-3 rounded wafu-subtle-box">
                            <div>
                                <div class="d-flex flex-wrap align-items-center gap-2">
                                    <span class="la-badge la-badge--{{ $alert['severity'] === 'critical' ? 'danger' : 'warning' }}">
                                        {{ trans('lavero-admin-wafu::wafu.severity_' . $alert['severity']) }}
                                    </span>
                                    <span class="fw-semibold">{{ $alertTitle }}</span>
                                    <code class="la-code">{{ $alert['target'] }}</code>
                                    <span class="text-muted small la-tabular">{{ trans('lavero-admin-wafu::wafu.alert_risk', ['score' => $alert['risk_score']]) }}</span>
                                </div>
                                <div class="text-muted small mt-1">
                                    @if($alertType === 'subnet_wave')
                                        {{ trans('lavero-admin-wafu::wafu.alert_subnet_wave_desc', ['count' => $alert['count']]) }}
                                    @elseif($alertType === 'burst_attack')
                                        {{ trans('lavero-admin-wafu::wafu.alert_burst_attack_desc', ['count' => $alert['count']]) }}
                                    @else
                                        {{ trans('lavero-admin-wafu::wafu.alert_recon_exploit_desc', ['modules' => implode(', ', array_map(static fn ($m) => $moduleLabels[$m] ?? $m, (array) $alert['modules']))]) }}
                                    @endif
                                </div>
                            </div>
                            <div>
                                @if($alertType === 'subnet_wave')
                                    <form action="{{ route('wafu.center.subnet.block') }}" method="POST" class="d-inline">
                                        @csrf
                                        <input type="hidden" name="subnet" value="{{ $alert['target'] }}">
                                        <input type="hidden" name="reason" value="{{ trans('lavero-admin-wafu::wafu.predictive_reason_subnet', ['count' => $alert['count']]) }}">
                                        <button type="submit" class="btn btn-sm btn-soft-danger">
                                            <i class="icon-ban me-1"></i>{{ trans('lavero-admin-wafu::wafu.block_subnet') }}
                                        </button>
                                    </form>
                                @else
                                    <form action="{{ route('wafu.ip.toggle') }}" method="POST" class="d-inline">
                                        @csrf
                                        <input type="hidden" name="ip" value="{{ $alert['target'] }}">
                                        <input type="hidden" name="reason" value="{{ $alertType === 'burst_attack' ? trans('lavero-admin-wafu::wafu.predictive_reason_burst', ['count' => $alert['count']]) : trans('lavero-admin-wafu::wafu.predictive_reason_recon') }}">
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
                            <div class="la-empty py-3">
                                <div class="la-empty__icon"><i class="icon-shield-alt"></i></div>
                                <div class="la-empty__title">{{ trans('lavero-admin-wafu::wafu.no_data') }}</div>
                            </div>
                        @else
                            <div class="d-flex flex-column gap-3">
                                @foreach($vectors as $vec)
                                    <div>
                                        <div class="d-flex justify-content-between align-items-center mb-1 small">
                                            <span class="fw-medium">{{ $moduleLabels[$vec['module']] ?? $vec['module'] }}</span>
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
                            <div class="la-empty py-3">
                                <div class="la-empty__icon"><i class="icon-crosshairs"></i></div>
                                <div class="la-empty__title">{{ trans('lavero-admin-wafu::wafu.no_data') }}</div>
                            </div>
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
                                                <td><span class="la-badge la-badge--neutral">{{ $moduleLabels[$spot['primary_module']] ?? $spot['primary_module'] }}</span></td>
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
                                                <span class="la-badge la-badge--danger ms-1">{{ trans('lavero-admin-wafu::wafu.pre_exploit_badge') }}</span>
                                            @endif
                                        </td>
                                        <td>
                                            <span class="la-badge la-badge--{{ $attacker['risk_level'] === 'critical' ? 'danger' : ($attacker['risk_level'] === 'high' ? 'warning' : 'info') }} la-tabular">
                                                {{ $attacker['risk_score'] }}/100
                                            </span>
                                        </td>
                                        <td class="small">{{ implode(', ', array_map(static fn ($m) => $moduleLabels[$m] ?? $m, (array) $attacker['modules'])) }}</td>
                                        <td class="text-end la-tabular">{{ $attacker['events'] }}</td>
                                        <td class="text-end pe-3">
                                            <form action="{{ route('wafu.ip.toggle') }}" method="POST" class="d-inline">
                                                @csrf
                                                <input type="hidden" name="ip" value="{{ $attacker['ip'] }}">
                                                <input type="hidden" name="reason" value="{{ trans('lavero-admin-wafu::wafu.block_reason_security_center', ['score' => $attacker['risk_score']]) }}">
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

    {{-- Workspace: Suggestions Queue --}}
    <div class="d-flex flex-column gap-3 {{ $activeTab === 'suggestions' ? '' : 'd-none' }}" data-center-panel="suggestions">
        <div class="card">
            <div class="card-header d-flex flex-wrap align-items-center justify-content-between gap-2">
                <div class="d-flex flex-wrap align-items-center gap-2">
                    <h6 class="mb-0 fw-semibold">
                        <i class="icon-lightbulb me-1"></i>{{ trans('lavero-admin-wafu::wafu.suggestions_queue') }}
                    </h6>
                    @if($safePendingCount > 0)
                        <form action="{{ route('wafu.center.suggestions.apply_safe') }}" method="POST" class="d-inline">
                            @csrf
                            <button type="submit" class="btn btn-sm btn-primary">
                                <i class="icon-check-double me-1"></i>{{ trans('lavero-admin-wafu::wafu.apply_safe_suggestions', ['count' => $safePendingCount]) }}
                            </button>
                        </form>
                    @endif
                </div>

                <div class="d-flex flex-wrap align-items-center gap-2">
                    <div class="la-segmented" role="group">
                        @foreach(['pending' => 'status_pending', 'applied' => 'status_applied', 'dismissed' => 'status_dismissed', 'all' => 'status_all'] as $st => $langKey)
                            <a href="{{ route('wafu.center', ['days' => $days, 'status' => $st, 'severity' => $severityFilter, 'tab' => 'suggestions']) }}"
                               class="la-segmented__item {{ $statusFilter === $st ? 'is-active' : '' }}">
                                {{ trans('lavero-admin-wafu::wafu.' . $langKey) }}
                                @if(isset($counts[$st]))
                                    <span class="ms-1 text-muted la-tabular">{{ $counts[$st] }}</span>
                                @endif
                            </a>
                        @endforeach
                    </div>
                </div>
            </div>

            <div class="card-body border-bottom py-2 d-flex flex-wrap align-items-center gap-2">
                <span class="small text-muted me-1">{{ trans('lavero-admin-wafu::wafu.severity_filter') }}:</span>
                <div class="la-segmented" role="group">
                    @foreach(['all' => 'severity_all', 'critical' => 'severity_critical', 'high' => 'severity_high', 'medium' => 'severity_medium', 'low' => 'severity_low'] as $sev => $sevKey)
                        <a href="{{ route('wafu.center', ['days' => $days, 'status' => $statusFilter, 'severity' => $sev, 'tab' => 'suggestions']) }}"
                           class="la-segmented__item {{ $severityFilter === $sev ? 'is-active' : '' }}">
                            @if($sev === 'critical')
                                <span class="la-dot la-dot--danger"></span>
                            @elseif($sev === 'high')
                                <span class="la-dot la-dot--warning"></span>
                            @elseif($sev === 'medium')
                                <span class="la-dot la-dot--info"></span>
                            @endif
                            {{ trans('lavero-admin-wafu::wafu.' . $sevKey) }}
                        </a>
                    @endforeach
                </div>
            </div>

            <div class="card-body">
                @if($suggestions->isEmpty())
                    <div class="la-empty">
                        <div class="la-empty__icon"><i class="icon-check-circle"></i></div>
                        <div class="la-empty__title">{{ trans('lavero-admin-wafu::wafu.no_suggestions') }}</div>
                    </div>
                @else
                    <div class="d-flex flex-column gap-3">
                        @foreach($suggestions as $sug)
                            @php
                                $canApply = $sug->type !== 'false_positive_review';
                                $canDryRun = in_array($sug->type, ['custom_pattern', 'uri_deny_prefix', 'bad_bot_ua', 'ip_block', 'cidr_block'], true);
                                $typeKey = 'sug_type_' . $sug->type;
                                $typeLabel = trans('lavero-admin-wafu::wafu.' . $typeKey);
                                if ($typeLabel === 'lavero-admin-wafu::wafu.' . $typeKey) {
                                    $typeLabel = (string) $sug->type;
                                }
                            @endphp
                            <div class="p-3 rounded wafu-subtle-box" id="suggestion-{{ $sug->id }}" data-suggestion-id="{{ $sug->id }}">
                                <div class="d-flex flex-wrap align-items-start justify-content-between gap-3">
                                    <div class="d-flex flex-column gap-1 flex-grow-1 min-w-0">
                                        <div class="d-flex flex-wrap align-items-center gap-2">
                                            <span class="la-badge la-badge--{{ $sug->severity === 'critical' ? 'danger' : ($sug->severity === 'high' ? 'warning' : ($sug->severity === 'medium' ? 'info' : 'neutral')) }}">
                                                {{ trans('lavero-admin-wafu::wafu.severity_' . $sug->severity) }}
                                            </span>
                                            <span class="la-badge la-badge--neutral">{{ $typeLabel }}</span>
                                            @if($sug->module)
                                                <code class="la-code">{{ $moduleLabels[$sug->module] ?? $sug->module }}</code>
                                            @endif
                                            <span class="la-pill">
                                                <span class="la-dot {{ $sug->status === 'applied' ? 'la-dot--success' : ($sug->status === 'pending' ? 'la-dot--warning' : '') }}"></span>
                                                {{ trans('lavero-admin-wafu::wafu.' . ($statusLabels[$sug->status] ?? 'status_pending')) }}
                                            </span>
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

                                    @if($canDryRun)
                                        <div class="d-flex flex-wrap align-items-center gap-2">
                                            <button type="button"
                                                    class="btn btn-sm btn-outline-secondary wafu-dry-run-btn"
                                                    data-type="{{ $sug->type }}"
                                                    data-module="{{ $sug->module }}"
                                                    data-value="{{ $sug->rule_value }}">
                                                <i class="icon-search me-1"></i>{{ trans('lavero-admin-wafu::wafu.dry_run') }}
                                            </button>
                                        </div>
                                    @endif
                                </div>

                                @if($sug->status === 'pending')
                                    <div class="d-flex flex-wrap align-items-end gap-2 mt-3">
                                        @if($canApply)
                                            <form action="{{ route('wafu.center.suggestion.apply', $sug->id) }}" method="POST" class="d-flex flex-wrap align-items-end gap-2 flex-grow-1">
                                                @csrf
                                                <div class="flex-grow-1" style="min-width: 220px;">
                                                    <label class="form-label small text-muted mb-1" for="sug_value_{{ $sug->id }}">{{ trans('lavero-admin-wafu::wafu.sug_edit_value') }}</label>
                                                    <input type="text" name="rule_value" id="sug_value_{{ $sug->id }}" value="{{ $sug->rule_value }}" class="form-control form-control-sm font-monospace">
                                                </div>
                                                <button type="submit" class="btn btn-sm btn-soft-primary">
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
                                    </div>
                                @else
                                    <form action="{{ route('wafu.center.suggestion.status', $sug->id) }}" method="POST" class="d-flex flex-wrap align-items-end gap-2 mt-3">
                                        @csrf
                                        <div class="flex-grow-1" style="min-width: 220px;">
                                            <label class="form-label small text-muted mb-1" for="sug_status_value_{{ $sug->id }}">{{ trans('lavero-admin-wafu::wafu.sug_edit_value') }}</label>
                                            <input type="text" name="rule_value" id="sug_status_value_{{ $sug->id }}" value="{{ $sug->rule_value }}" class="form-control form-control-sm font-monospace">
                                        </div>
                                        <div class="d-flex flex-wrap align-items-center gap-2">
                                            @if($sug->status === 'applied')
                                                <button type="submit" name="status" value="pending" class="btn btn-sm btn-soft-warning">
                                                    <i class="icon-undo me-1"></i>{{ trans('lavero-admin-wafu::wafu.sug_revert') }}
                                                </button>
                                                @if($canApply)
                                                    <button type="submit" name="status" value="applied" class="btn btn-sm btn-outline-primary">
                                                        <i class="icon-sync me-1"></i>{{ trans('lavero-admin-wafu::wafu.sug_reapply') }}
                                                    </button>
                                                @endif
                                                <button type="submit" name="status" value="dismissed" class="btn btn-sm btn-outline-secondary">
                                                    {{ trans('lavero-admin-wafu::wafu.sug_mark_dismissed') }}
                                                </button>
                                            @else
                                                <button type="submit" name="status" value="pending" class="btn btn-sm btn-outline-secondary">
                                                    <i class="icon-undo me-1"></i>{{ trans('lavero-admin-wafu::wafu.sug_reopen') }}
                                                </button>
                                                @if($canApply)
                                                    <button type="submit" name="status" value="applied" class="btn btn-sm btn-soft-primary">
                                                        <i class="icon-check me-1"></i>{{ trans('lavero-admin-wafu::wafu.apply_rule') }}
                                                    </button>
                                                @endif
                                            @endif
                                        </div>
                                    </form>
                                @endif
                                <div class="wafu-dry-run-output mt-2 d-none small"></div>
                            </div>
                        @endforeach
                    </div>
                @endif
            </div>
        </div>
    </div>

    {{-- Workspace: Rules (Builder + Module Manager) --}}
    <div class="d-flex flex-column gap-3 {{ $activeTab === 'rules' ? '' : 'd-none' }}" data-center-panel="rules">
        {{-- Visual Rule Builder --}}
        <div class="card">
            <div class="card-header">
                <h6 class="mb-0 fw-semibold">
                    <i class="icon-plus-circle me-1"></i>{{ trans('lavero-admin-wafu::wafu.rule_builder_title') }}
                </h6>
                <div class="text-muted small mt-1">{{ trans('lavero-admin-wafu::wafu.rule_builder_desc') }}</div>
            </div>
            <div class="card-body">
                <form action="{{ route('wafu.center.rules.store') }}" method="POST" id="wafu-rule-builder-form" class="row g-3">
                    @csrf
                    <div class="col-md-3">
                        <label class="form-label small fw-medium" for="wafu-builder-module">{{ trans('lavero-admin-wafu::wafu.builder_target') }}</label>
                        <select name="module" id="wafu-builder-module" class="form-select form-select-sm">
                            @foreach($builderModules as $key => $mod)
                                <option value="{{ $key }}">{{ $mod['label'] }}</option>
                            @endforeach
                        </select>
                        <div id="wafu-builder-module-desc" class="form-text small"></div>
                    </div>
                    <div class="col-md-3">
                        <label class="form-label small fw-medium" for="wafu-builder-match-type">{{ trans('lavero-admin-wafu::wafu.match_type') }}</label>
                        <select name="match_type" id="wafu-builder-match-type" class="form-select form-select-sm">
                            <option value="contains">{{ trans('lavero-admin-wafu::wafu.match_contains') }}</option>
                            <option value="prefix">{{ trans('lavero-admin-wafu::wafu.match_prefix') }}</option>
                            <option value="exact">{{ trans('lavero-admin-wafu::wafu.match_exact') }}</option>
                            <option value="regex">{{ trans('lavero-admin-wafu::wafu.match_regex') }}</option>
                        </select>
                        <div id="wafu-builder-prefix-hint" class="form-text small d-none">{{ trans('lavero-admin-wafu::wafu.builder_uri_prefix_hint') }}</div>
                    </div>
                    <div class="col-md-6">
                        <label class="form-label small fw-medium" for="wafu-builder-value">{{ trans('lavero-admin-wafu::wafu.rule_value') }}</label>
                        <input type="text" name="value" id="wafu-builder-value" class="form-control form-control-sm font-monospace" placeholder="{{ trans('lavero-admin-wafu::wafu.builder_value_placeholder') }}" required autocomplete="off">
                    </div>
                    <div class="col-md-5">
                        <label class="form-label small fw-medium" for="wafu-builder-title">{{ trans('lavero-admin-wafu::wafu.rule_title_optional') }}</label>
                        <input type="text" name="title" id="wafu-builder-title" class="form-control form-control-sm" placeholder="{{ trans('lavero-admin-wafu::wafu.rule_title_placeholder') }}">
                    </div>
                    <div class="col-md-2">
                        <label class="form-label small fw-medium" for="wafu-builder-days">{{ trans('lavero-admin-wafu::wafu.builder_lookback') }}</label>
                        <select id="wafu-builder-days" class="form-select form-select-sm">
                            <option value="7">7d</option>
                            <option value="30" selected>30d</option>
                            <option value="90">90d</option>
                        </select>
                    </div>
                    <div class="col-md-5 d-flex align-items-end gap-2">
                        <button type="button" class="btn btn-sm btn-outline-secondary" id="wafu-builder-dry-run">
                            <i class="icon-search me-1"></i>{{ trans('lavero-admin-wafu::wafu.dry_run') }}
                        </button>
                        <button type="submit" class="btn btn-sm btn-primary">
                            <i class="icon-plus me-1"></i>{{ trans('lavero-admin-wafu::wafu.create_rule') }}
                        </button>
                    </div>
                    <div class="col-12">
                        <div class="p-3 rounded wafu-subtle-box small" id="wafu-builder-preview">
                            <div class="text-muted">{{ trans('lavero-admin-wafu::wafu.builder_regex_preview') }}</div>
                            <code class="la-code d-block mt-1 text-break" id="wafu-builder-preview-code"></code>
                            <div class="mt-1" id="wafu-builder-preview-status"></div>
                        </div>
                    </div>
                    <div class="col-12">
                        <div class="small">
                            <span class="text-muted me-2">{{ trans('lavero-admin-wafu::wafu.builder_examples') }}:</span>
                            <span id="wafu-builder-examples" class="d-inline-flex flex-wrap gap-1"></span>
                        </div>
                    </div>
                    <div class="col-12">
                        <div id="wafu-builder-dry-run-output" class="d-none small"></div>
                    </div>
                </form>
            </div>
        </div>

        {{-- Rule Management --}}
        <div class="card wafu-rules-manager">
            <div class="card-header d-flex flex-wrap align-items-center justify-content-between gap-2">
                <div>
                    <h6 class="mb-0 fw-semibold">
                        <i class="icon-sliders-h me-1"></i>{{ trans('lavero-admin-wafu::wafu.rules_manager_title') }}
                    </h6>
                    <div class="text-muted small mt-1">{{ trans('lavero-admin-wafu::wafu.rules_manager_desc') }}</div>
                </div>
                <div class="d-flex flex-wrap align-items-center gap-2">
                    <div class="la-segmented" role="group" id="wafu-module-filter">
                        <button type="button" class="la-segmented__item is-active" data-module-filter="all">{{ trans('lavero-admin-wafu::wafu.filter_all_modules') }}</button>
                        <button type="button" class="la-segmented__item" data-module-filter="enabled">{{ trans('lavero-admin-wafu::wafu.filter_enabled') }}</button>
                        <button type="button" class="la-segmented__item" data-module-filter="disabled">{{ trans('lavero-admin-wafu::wafu.filter_disabled') }}</button>
                        <button type="button" class="la-segmented__item" data-module-filter="custom">{{ trans('lavero-admin-wafu::wafu.filter_custom') }}</button>
                    </div>
                    <input type="search" id="wafu-module-search" class="form-control form-control-sm" style="min-width: 190px;" placeholder="{{ trans('lavero-admin-wafu::wafu.search_modules_placeholder') }}">
                </div>
            </div>
            <div class="card-body d-flex flex-column gap-3">
                @foreach($rulesData as $ruleMod)
                    @php
                        $modKey = (string) $ruleMod['key'];
                        $isEnabled = !empty($ruleMod['enabled']);
                        $tileColor = in_array((string) $ruleMod['color'], ['primary', 'success', 'info', 'warning', 'danger'], true)
                            ? (string) $ruleMod['color']
                            : 'info';
                        $customPatterns = (array) ($ruleMod['custom_patterns'] ?? []);
                        $customPrefixes = (array) ($ruleMod['custom_prefixes'] ?? []);
                        $customUriPatterns = (array) ($ruleMod['custom_uri_patterns'] ?? []);
                        $builtinStates = (array) ($ruleMod['builtin_states'] ?? []);
                        $builtinOverrideCount = (int) ($ruleMod['builtin_override_count'] ?? 0);
                        $remotePrefixes = (array) ($ruleMod['remote_prefixes'] ?? []);
                        $patternList = $modKey === 'uri_rules' ? $customUriPatterns : $customPatterns;
                        $customTotal = count($patternList) + count($customPrefixes);
                        $builtinTotal = count($builtinStates);
                    @endphp
                    <div class="wafu-rule-card {{ $isEnabled ? '' : 'is-disabled' }}"
                         data-rule-module="{{ $modKey }}"
                         data-module-enabled="{{ $isEnabled ? '1' : '0' }}"
                         data-module-custom="{{ $customTotal + $builtinOverrideCount }}"
                         data-module-search="{{ mb_strtolower($modKey . ' ' . $ruleMod['label'] . ' ' . $ruleMod['description']) }}">
                        <div class="wafu-rule-head">
                            <span class="la-kpi-icon la-kpi-icon--{{ $tileColor }}"><i class="{{ $ruleMod['icon'] }}"></i></span>
                            <div class="wafu-rule-heading">
                                <div class="d-flex flex-wrap align-items-center gap-2">
                                    <span class="fw-semibold wafu-rule-title">{{ $ruleMod['label'] }}</span>
                                    <span class="la-badge la-badge--{{ $isEnabled ? 'success' : 'neutral' }}">
                                        {{ trans('lavero-admin-wafu::wafu.' . ($isEnabled ? 'module_enabled' : 'module_disabled')) }}
                                    </span>
                                    @if($ruleMod['is_pattern'])
                                        <span class="la-badge la-badge--neutral la-tabular">{{ trans('lavero-admin-wafu::wafu.builtin_rules') }}: {{ $builtinTotal }}</span>
                                        @if($builtinOverrideCount > 0)
                                            <span class="la-badge la-badge--warning la-tabular">{{ trans('lavero-admin-wafu::wafu.builtin_modified') }}: {{ $builtinOverrideCount }}</span>
                                        @endif
                                        @if($ruleMod['remote_count'] > 0)
                                            <span class="la-badge la-badge--info la-tabular">{{ trans('lavero-admin-wafu::wafu.remote_rules_loaded') }}: {{ $ruleMod['remote_count'] }}</span>
                                        @endif
                                    @endif
                                    @if($modKey === 'ip_blocklist' && isset($ruleMod['blocked_count']))
                                        <span class="la-badge la-badge--neutral la-tabular">{{ trans('lavero-admin-wafu::wafu.blocked_ips_count', ['count' => $ruleMod['blocked_count']]) }}</span>
                                    @endif
                                </div>
                                <div class="text-muted small mt-1">{{ $ruleMod['description'] }}</div>
                            </div>
                            <form action="{{ route('wafu.center.module.config') }}" method="POST" class="wafu-rule-toggle-form">
                                @csrf
                                <input type="hidden" name="module" value="{{ $modKey }}">
                                <input type="hidden" name="intent" value="toggle">
                                <input type="hidden" name="enabled" value="{{ $isEnabled ? '0' : '1' }}">
                                <button type="submit" class="btn btn-sm {{ $isEnabled ? 'btn-outline-secondary' : 'btn-soft-success' }}">
                                    <i class="icon-power-off me-1"></i>{{ trans('lavero-admin-wafu::wafu.' . ($isEnabled ? 'disable_module' : 'enable_module')) }}
                                </button>
                            </form>
                        </div>

                        @if(!empty($ruleMod['has_action']))
                            <form action="{{ route('wafu.center.module.config') }}" method="POST" class="wafu-rule-controls">
                                @csrf
                                <input type="hidden" name="module" value="{{ $modKey }}">
                                <input type="hidden" name="intent" value="rules">
                                <div class="wafu-control">
                                    <label class="form-label" for="rule_action_{{ $modKey }}">{{ trans('lavero-admin-wafu::wafu.module_action') }}</label>
                                    <select name="action" id="rule_action_{{ $modKey }}" class="form-select form-select-sm">
                                        @foreach($actions as $actionKey)
                                            <option value="{{ $actionKey }}" {{ ($ruleMod['action'] ?? 'block') === $actionKey ? 'selected' : '' }}>
                                                {{ trans('lavero-admin-wafu::wafu.action_' . $actionKey) }}
                                            </option>
                                        @endforeach
                                    </select>
                                </div>
                                @if(!empty($ruleMod['has_targets']))
                                    <div class="wafu-control wafu-control--grow">
                                        <span class="form-label d-block">{{ trans('lavero-admin-wafu::wafu.inspection_targets') }}</span>
                                        <div class="d-flex flex-wrap gap-1">
                                            @foreach($targets as $target)
                                                <input class="btn-check" type="checkbox" name="targets[]" value="{{ $target }}" id="rule_target_{{ $modKey }}_{{ $target }}" autocomplete="off" {{ in_array($target, (array) $ruleMod['targets'], true) ? 'checked' : '' }}>
                                                <label class="btn btn-sm btn-outline-secondary wafu-chip-check" for="rule_target_{{ $modKey }}_{{ $target }}">{{ trans('lavero-admin-wafu::wafu.target_' . $target) }}</label>
                                            @endforeach
                                        </div>
                                    </div>
                                @endif
                                <div class="wafu-control wafu-control--action">
                                    <button type="submit" class="btn btn-sm btn-outline-primary">
                                        <i class="icon-check me-1"></i>{{ trans('lavero-admin-wafu::wafu.save_rule') }}
                                    </button>
                                </div>
                            </form>
                        @endif

                        @if(!empty($ruleMod['threshold']))
                            <form action="{{ route('wafu.center.module.config') }}" method="POST" class="wafu-rule-controls">
                                @csrf
                                <input type="hidden" name="module" value="{{ $modKey }}">
                                <input type="hidden" name="intent" value="thresholds">
                                <div class="wafu-control wafu-control--narrow">
                                    <label class="form-label" for="rule_limit_{{ $modKey }}">{{ trans('lavero-admin-wafu::wafu.rule_limit') }}</label>
                                    <input type="number" min="1" name="limit" id="rule_limit_{{ $modKey }}" value="{{ $ruleMod['limit'] ?? 0 }}" class="form-control form-control-sm">
                                </div>
                                <div class="wafu-control wafu-control--narrow">
                                    <label class="form-label" for="rule_interval_{{ $modKey }}">{{ trans('lavero-admin-wafu::wafu.rule_interval') }}</label>
                                    <input type="number" min="1" name="interval" id="rule_interval_{{ $modKey }}" value="{{ $ruleMod['interval'] ?? 0 }}" class="form-control form-control-sm">
                                </div>
                                <div class="wafu-control">
                                    <label class="form-label" for="rule_key_by_{{ $modKey }}">{{ trans('lavero-admin-wafu::wafu.key_by') }}</label>
                                    <select name="key_by" id="rule_key_by_{{ $modKey }}" class="form-select form-select-sm">
                                        <option value="ip" {{ ($ruleMod['key_by'] ?? 'ip') === 'ip' ? 'selected' : '' }}>{{ trans('lavero-admin-wafu::wafu.key_by_ip') }}</option>
                                        <option value="ip+uri" {{ ($ruleMod['key_by'] ?? '') === 'ip+uri' ? 'selected' : '' }}>{{ trans('lavero-admin-wafu::wafu.key_by_ip_uri') }}</option>
                                    </select>
                                </div>
                                <div class="wafu-control">
                                    <label class="form-label" for="rule_threshold_action_{{ $modKey }}">{{ trans('lavero-admin-wafu::wafu.module_action') }}</label>
                                    <select name="action" id="rule_threshold_action_{{ $modKey }}" class="form-select form-select-sm">
                                        @foreach($actions as $actionKey)
                                            <option value="{{ $actionKey }}" {{ ($ruleMod['action'] ?? 'challenge') === $actionKey ? 'selected' : '' }}>
                                                {{ trans('lavero-admin-wafu::wafu.action_' . $actionKey) }}
                                            </option>
                                        @endforeach
                                    </select>
                                </div>
                                <div class="wafu-control wafu-control--action">
                                    <button type="submit" class="btn btn-sm btn-outline-primary">
                                        <i class="icon-check me-1"></i>{{ trans('lavero-admin-wafu::wafu.save_rule') }}
                                    </button>
                                </div>
                            </form>
                        @endif

                        @if($modKey === 'method_allowlist')
                            <div class="wafu-rule-section wafu-rule-section--inline">
                                <span class="wafu-section-title">{{ trans('lavero-admin-wafu::wafu.allowed_methods') }}</span>
                                <div class="d-flex flex-wrap gap-1">
                                    @foreach((array) ($ruleMod['allow_methods'] ?? []) as $method)
                                        <code class="la-code">{{ $method }}</code>
                                    @endforeach
                                </div>
                            </div>
                        @endif

                        @if($modKey === 'ip_blocklist')
                            <div class="wafu-rule-section wafu-rule-section--inline">
                                <span class="wafu-section-title">{{ trans('lavero-admin-wafu::wafu.blocked_ips_count', ['count' => $ruleMod['blocked_count'] ?? 0]) }}</span>
                                <a href="{{ admin_url('wafu/blocks') }}" class="btn btn-sm btn-outline-secondary">
                                    <i class="icon-ban me-1"></i>{{ trans('lavero-admin-wafu::wafu.blocks') }}
                                </a>
                            </div>
                        @endif

                        @if($ruleMod['is_pattern'])
                            <div class="wafu-rule-section">
                                <div class="wafu-section-head">
                                    <span class="wafu-section-title">{{ trans('lavero-admin-wafu::wafu.custom_rules') }}</span>
                                    <span class="la-badge la-badge--neutral la-tabular">{{ $customTotal }}</span>
                                </div>

                                @if($ruleMod['is_uri'])
                                    <div class="wafu-rule-group">
                                        <div class="wafu-section-label">{{ trans('lavero-admin-wafu::wafu.uri_prefixes') }}</div>
                                        @if(empty($customPrefixes))
                                            <div class="wafu-empty-line">{{ trans('lavero-admin-wafu::wafu.no_custom_rules') }}</div>
                                        @else
                                            <div class="wafu-rule-list">
                                                @foreach($customPrefixes as $prefix)
                                                    <div class="wafu-rule-item">
                                                        <div class="wafu-rule-item-main">
                                                            <code class="la-code wafu-rule-code">{{ $prefix }}</code>
                                                            <div class="la-row-actions">
                                                                <button type="button" class="la-row-btn la-row-btn--edit wafu-rule-edit-toggle" title="{{ trans('lavero-admin-wafu::wafu.edit_rule') }}" aria-label="{{ trans('lavero-admin-wafu::wafu.edit_rule') }}" aria-expanded="false">
                                                                    <i class="icon-pencil-alt"></i>
                                                                </button>
                                                                <form action="{{ route('wafu.center.rules.delete') }}" method="POST" class="d-inline wafu-confirm-form" data-confirm="{{ trans('lavero-admin-wafu::wafu.delete_rule_confirm') }}">
                                                                    @csrf
                                                                    <input type="hidden" name="module" value="uri_rules">
                                                                    <input type="hidden" name="kind" value="prefix">
                                                                    <input type="hidden" name="value" value="{{ $prefix }}">
                                                                    <button type="submit" class="la-row-btn la-row-btn--delete" title="{{ trans('lavero-admin-wafu::wafu.delete_rule') }}" aria-label="{{ trans('lavero-admin-wafu::wafu.delete_rule') }}">
                                                                        <i class="icon-trash"></i>
                                                                    </button>
                                                                </form>
                                                            </div>
                                                        </div>
                                                        <form action="{{ route('wafu.center.rules.update') }}" method="POST" class="wafu-rule-edit d-none">
                                                            @csrf
                                                            <input type="hidden" name="module" value="uri_rules">
                                                            <input type="hidden" name="kind" value="prefix">
                                                            <input type="hidden" name="old" value="{{ $prefix }}">
                                                            <div class="input-group input-group-sm">
                                                                <input type="text" name="value" value="{{ $prefix }}" class="form-control font-monospace" aria-label="{{ trans('lavero-admin-wafu::wafu.edit_rule') }}">
                                                                <button type="submit" class="btn btn-outline-primary">{{ trans('lavero-admin-wafu::wafu.save_rule') }}</button>
                                                                <button type="button" class="btn btn-outline-secondary wafu-rule-edit-cancel">{{ trans('lavero-admin-wafu::wafu.close') }}</button>
                                                            </div>
                                                        </form>
                                                    </div>
                                                @endforeach
                                            </div>
                                        @endif
                                        <form action="{{ route('wafu.center.rules.store') }}" method="POST" class="wafu-add-rule">
                                            @csrf
                                            <input type="hidden" name="module" value="uri_rules">
                                            <input type="hidden" name="match_type" value="prefix">
                                            <div class="input-group input-group-sm">
                                                <input type="text" name="value" class="form-control font-monospace" placeholder="{{ trans('lavero-admin-wafu::wafu.add_prefix_placeholder') }}" aria-label="{{ trans('lavero-admin-wafu::wafu.uri_prefixes') }}" required>
                                                <button type="submit" class="btn btn-outline-primary">
                                                    <i class="icon-plus me-1"></i>{{ trans('lavero-admin-wafu::wafu.add_rule') }}
                                                </button>
                                            </div>
                                        </form>
                                    </div>
                                @endif

                                <div class="wafu-rule-group">
                                    <div class="wafu-section-label">{{ $modKey === 'uri_rules' ? trans('lavero-admin-wafu::wafu.custom_uri_patterns') : trans('lavero-admin-wafu::wafu.custom_patterns') }}</div>
                                    @if(empty($patternList))
                                        <div class="wafu-empty-line">{{ trans('lavero-admin-wafu::wafu.no_custom_rules') }}</div>
                                    @else
                                        <div class="wafu-rule-list">
                                            @foreach($patternList as $pattern)
                                                <div class="wafu-rule-item">
                                                    <div class="wafu-rule-item-main">
                                                        <code class="la-code wafu-rule-code">{{ $pattern }}</code>
                                                        <div class="la-row-actions">
                                                            <button type="button" class="la-row-btn la-row-btn--edit wafu-rule-edit-toggle" title="{{ trans('lavero-admin-wafu::wafu.edit_rule') }}" aria-label="{{ trans('lavero-admin-wafu::wafu.edit_rule') }}" aria-expanded="false">
                                                                <i class="icon-pencil-alt"></i>
                                                            </button>
                                                            <form action="{{ route('wafu.center.rules.delete') }}" method="POST" class="d-inline wafu-confirm-form" data-confirm="{{ trans('lavero-admin-wafu::wafu.delete_rule_confirm') }}">
                                                                @csrf
                                                                <input type="hidden" name="module" value="{{ $modKey }}">
                                                                <input type="hidden" name="kind" value="pattern">
                                                                <input type="hidden" name="value" value="{{ $pattern }}">
                                                                <button type="submit" class="la-row-btn la-row-btn--delete" title="{{ trans('lavero-admin-wafu::wafu.delete_rule') }}" aria-label="{{ trans('lavero-admin-wafu::wafu.delete_rule') }}">
                                                                    <i class="icon-trash"></i>
                                                                </button>
                                                            </form>
                                                        </div>
                                                    </div>
                                                    <form action="{{ route('wafu.center.rules.update') }}" method="POST" class="wafu-rule-edit d-none">
                                                        @csrf
                                                        <input type="hidden" name="module" value="{{ $modKey }}">
                                                        <input type="hidden" name="kind" value="pattern">
                                                        <input type="hidden" name="old" value="{{ $pattern }}">
                                                        <div class="input-group input-group-sm">
                                                            <input type="text" name="value" value="{{ $pattern }}" class="form-control font-monospace" aria-label="{{ trans('lavero-admin-wafu::wafu.edit_rule') }}">
                                                            <button type="submit" class="btn btn-outline-primary">{{ trans('lavero-admin-wafu::wafu.save_rule') }}</button>
                                                            <button type="button" class="btn btn-outline-secondary wafu-rule-edit-cancel">{{ trans('lavero-admin-wafu::wafu.close') }}</button>
                                                        </div>
                                                    </form>
                                                </div>
                                            @endforeach
                                        </div>
                                    @endif
                                    <form action="{{ route('wafu.center.rules.store') }}" method="POST" class="wafu-add-rule">
                                        @csrf
                                        <input type="hidden" name="module" value="{{ $modKey }}">
                                        <input type="hidden" name="match_type" value="regex">
                                        <div class="input-group input-group-sm">
                                            <input type="text" name="value" class="form-control font-monospace" placeholder="{{ trans('lavero-admin-wafu::wafu.add_pattern_placeholder') }}" aria-label="{{ $modKey === 'uri_rules' ? trans('lavero-admin-wafu::wafu.custom_uri_patterns') : trans('lavero-admin-wafu::wafu.custom_patterns') }}" required>
                                            <button type="submit" class="btn btn-outline-primary">
                                                <i class="icon-plus me-1"></i>{{ trans('lavero-admin-wafu::wafu.add_rule') }}
                                            </button>
                                        </div>
                                    </form>
                                </div>

                                <details class="wafu-builtin">
                                    <summary>
                                        <span class="d-inline-flex align-items-center gap-2">
                                            <i class="icon-angle-right wafu-builtin-caret"></i>
                                            {{ trans('lavero-admin-wafu::wafu.builtin_rules') }}
                                        </span>
                                        <span class="d-inline-flex align-items-center gap-1">
                                            @if($builtinOverrideCount > 0)
                                                <span class="la-badge la-badge--warning la-tabular">{{ trans('lavero-admin-wafu::wafu.builtin_modified') }}: {{ $builtinOverrideCount }}</span>
                                            @endif
                                            <span class="la-badge la-badge--neutral la-tabular">{{ $builtinTotal }}</span>
                                        </span>
                                    </summary>
                                    <div class="wafu-builtin-panel">
                                        @if(empty($builtinStates))
                                            <span class="text-muted small">{{ trans('lavero-admin-wafu::wafu.no_builtin_patterns') }}</span>
                                        @else
                                            <div class="d-flex flex-wrap align-items-center justify-content-between gap-2 mb-2">
                                                <input type="search" class="form-control form-control-sm wafu-builtin-search" style="max-width: 280px;" placeholder="{{ trans('lavero-admin-wafu::wafu.builtin_search_placeholder') }}">
                                                @if($builtinOverrideCount > 0)
                                                    <form action="{{ route('wafu.center.builtin.reset') }}" method="POST" class="d-inline wafu-confirm-form" data-confirm="{{ trans('lavero-admin-wafu::wafu.builtin_reset_confirm') }}">
                                                        @csrf
                                                        <input type="hidden" name="module" value="{{ $modKey }}">
                                                        <input type="hidden" name="kind" value="{{ $modKey === 'uri_rules' ? 'all' : 'pattern' }}">
                                                        <button type="submit" class="btn btn-sm btn-soft-warning">
                                                            <i class="icon-undo me-1"></i>{{ trans('lavero-admin-wafu::wafu.builtin_reset_all') }}
                                                        </button>
                                                    </form>
                                                @endif
                                            </div>
                                            <div class="wafu-rule-list wafu-builtin-list">
                                                @foreach($builtinStates as $state)
                                                    @php
                                                        $bKind = (string) ($state['kind'] ?? 'pattern');
                                                        $bOrig = (string) ($state['original'] ?? '');
                                                        $bEff = (string) ($state['effective'] ?? $bOrig);
                                                        $bDisabled = !empty($state['disabled']);
                                                        $bModified = !empty($state['modified']);
                                                    @endphp
                                                    <div class="wafu-rule-item {{ $bDisabled ? 'is-disabled' : '' }}" data-builtin-text="{{ mb_strtolower($bOrig . ' ' . $bEff) }}">
                                                        <div class="wafu-rule-item-main">
                                                            <code class="la-code wafu-rule-code {{ $bDisabled ? 'text-decoration-line-through opacity-50' : '' }}">{{ $bEff }}</code>
                                                            @if($bKind === 'prefix')
                                                                <span class="la-badge la-badge--neutral">URI</span>
                                                            @endif
                                                            @if($bDisabled)
                                                                <span class="la-badge la-badge--danger">{{ trans('lavero-admin-wafu::wafu.builtin_disabled') }}</span>
                                                            @elseif($bModified)
                                                                <span class="la-badge la-badge--warning">{{ trans('lavero-admin-wafu::wafu.builtin_modified') }}</span>
                                                            @endif
                                                            <div class="la-row-actions">
                                                                <button type="button" class="la-row-btn la-row-btn--edit wafu-rule-edit-toggle" title="{{ trans('lavero-admin-wafu::wafu.edit_rule') }}" aria-label="{{ trans('lavero-admin-wafu::wafu.edit_rule') }}" aria-expanded="false">
                                                                    <i class="icon-pencil-alt"></i>
                                                                </button>
                                                                <form action="{{ route('wafu.center.builtin.override') }}" method="POST" class="d-inline">
                                                                    @csrf
                                                                    <input type="hidden" name="module" value="{{ $modKey }}">
                                                                    <input type="hidden" name="kind" value="{{ $bKind }}">
                                                                    <input type="hidden" name="original" value="{{ $bOrig }}">
                                                                    <input type="hidden" name="action" value="{{ $bDisabled ? 'enable' : 'disable' }}">
                                                                    <button type="submit" class="la-row-btn" title="{{ trans('lavero-admin-wafu::wafu.' . ($bDisabled ? 'builtin_enable' : 'builtin_disable')) }}" aria-label="{{ trans('lavero-admin-wafu::wafu.' . ($bDisabled ? 'builtin_enable' : 'builtin_disable')) }}">
                                                                        <i class="icon-{{ $bDisabled ? 'check' : 'ban' }}"></i>
                                                                    </button>
                                                                </form>
                                                                @if($bModified || $bDisabled)
                                                                    <form action="{{ route('wafu.center.builtin.override') }}" method="POST" class="d-inline">
                                                                        @csrf
                                                                        <input type="hidden" name="module" value="{{ $modKey }}">
                                                                        <input type="hidden" name="kind" value="{{ $bKind }}">
                                                                        <input type="hidden" name="original" value="{{ $bOrig }}">
                                                                        <input type="hidden" name="action" value="restore">
                                                                        <button type="submit" class="la-row-btn" title="{{ trans('lavero-admin-wafu::wafu.builtin_restore') }}" aria-label="{{ trans('lavero-admin-wafu::wafu.builtin_restore') }}">
                                                                            <i class="icon-undo"></i>
                                                                        </button>
                                                                    </form>
                                                                @endif
                                                            </div>
                                                        </div>
                                                        <form action="{{ route('wafu.center.builtin.override') }}" method="POST" class="wafu-rule-edit d-none">
                                                            @csrf
                                                            <input type="hidden" name="module" value="{{ $modKey }}">
                                                            <input type="hidden" name="kind" value="{{ $bKind }}">
                                                            <input type="hidden" name="original" value="{{ $bOrig }}">
                                                            <input type="hidden" name="action" value="edit">
                                                            <div class="input-group input-group-sm">
                                                                <input type="text" name="replacement" value="{{ $bEff }}" class="form-control font-monospace" aria-label="{{ trans('lavero-admin-wafu::wafu.edit_rule') }}">
                                                                <button type="submit" class="btn btn-outline-primary">{{ trans('lavero-admin-wafu::wafu.save_rule') }}</button>
                                                                <button type="button" class="btn btn-outline-secondary wafu-rule-edit-cancel">{{ trans('lavero-admin-wafu::wafu.close') }}</button>
                                                            </div>
                                                        </form>
                                                    </div>
                                                @endforeach
                                            </div>
                                        @endif
                                        @if($ruleMod['remote_count'] > 0)
                                            <div class="mt-2">
                                                <span class="la-badge la-badge--info la-tabular">
                                                    {{ trans('lavero-admin-wafu::wafu.remote_rules_loaded') }}: {{ $ruleMod['remote_count'] }}
                                                    @if(!empty($remotePrefixes))
                                                        &middot; {{ trans('lavero-admin-wafu::wafu.uri_prefixes') }}: {{ count($remotePrefixes) }}
                                                    @endif
                                                </span>
                                            </div>
                                        @endif
                                    </div>
                                </details>
                            </div>
                        @endif
                    </div>
                @endforeach
            </div>
        </div>
    </div>

    {{-- Workspace: Remote Rules --}}
    <div class="d-flex flex-column gap-3 {{ $activeTab === 'remote' ? '' : 'd-none' }}" data-center-panel="remote">
        <div class="card">
            <div class="card-header d-flex flex-wrap align-items-center justify-content-between gap-2">
                <div>
                    <h6 class="mb-0 fw-semibold">
                        <i class="icon-cloud-download-alt me-1"></i>{{ trans('lavero-admin-wafu::wafu.remote_rules_title') }}
                    </h6>
                    <div class="text-muted small mt-1">{{ trans('lavero-admin-wafu::wafu.remote_rules_preview') }}</div>
                </div>
                <div class="d-flex flex-wrap align-items-center gap-2">
                    <a href="{{ admin_url('wafu/settings') }}" class="btn btn-sm btn-outline-secondary">
                        <i class="icon-cogs me-1"></i>{{ trans('lavero-admin-wafu::wafu.settings') }}
                    </a>
                    <form action="{{ route('wafu.center.remote.refresh') }}" method="POST" class="d-inline">
                        @csrf
                        <button type="submit" class="btn btn-sm btn-primary">
                            <i class="icon-sync me-1"></i>{{ trans('lavero-admin-wafu::wafu.remote_rules_refresh') }}
                        </button>
                    </form>
                </div>
            </div>
            <div class="card-body">
                @if($remoteRules['enabled'])
                    <div class="d-flex flex-wrap align-items-center gap-2 mb-3 small">
                        <span class="la-pill">
                            <span class="la-dot {{ $remoteRules['available'] ? 'la-dot--success' : 'la-dot--warning' }}"></span>
                            {{ $remoteRules['available'] ? trans('lavero-admin-wafu::wafu.module_enabled') : trans('lavero-admin-wafu::wafu.remote_rules_not_cached') }}
                        </span>
                        @if($remoteRules['endpoint'] !== '')
                            <code class="la-code text-break">{{ $remoteRules['endpoint'] }}</code>
                        @endif
                        @if($remoteRules['version'] !== '')
                            <span class="text-muted">{{ trans('lavero-admin-wafu::wafu.remote_rules_version') }}: {{ $remoteRules['version'] }}</span>
                        @endif
                        @if($remoteRules['fetched_at'] !== '')
                            <span class="text-muted la-tabular">{{ trans('lavero-admin-wafu::wafu.remote_rules_fetched_at') }}: {{ $remoteRules['fetched_at'] }}</span>
                        @endif
                        @if($remoteRules['ttl'] > 0)
                            <span class="text-muted la-tabular">{{ trans('lavero-admin-wafu::wafu.remote_rules_ttl') }}: {{ $remoteRules['ttl'] }}</span>
                        @endif
                    </div>
                    @if($remoteRules['available'])
                        <div class="row g-3">
                            <div class="col-lg-5">
                                <div class="small fw-semibold mb-2">{{ trans('lavero-admin-wafu::wafu.remote_rules_modules') }}</div>
                                @if(empty($remoteRules['module_names']))
                                    <div class="text-muted small">{{ trans('lavero-admin-wafu::wafu.no_data') }}</div>
                                @else
                                    <div class="d-flex flex-wrap gap-1">
                                        @foreach($remoteRules['module_names'] as $remoteModule)
                                            <span class="la-badge la-badge--neutral">{{ $moduleLabels[$remoteModule] ?? $remoteModule }}</span>
                                        @endforeach
                                    </div>
                                @endif
                            </div>
                            <div class="col-lg-7">
                                <div class="small fw-semibold mb-2">{{ trans('lavero-admin-wafu::wafu.remote_rules_pattern_sets') }}</div>
                                @if(empty($remoteRules['pattern_counts']))
                                    <div class="text-muted small">{{ trans('lavero-admin-wafu::wafu.no_data') }}</div>
                                @else
                                    <div class="card mb-0">
                                        <div class="card-body p-0">
                                            <div class="table-responsive">
                                                <table class="table table-hover align-middle mb-0">
                                                    <thead>
                                                        <tr>
                                                            <th class="ps-3">{{ trans('lavero-admin-wafu::wafu.remote_rules_patterns') }}</th>
                                                            <th class="text-end pe-3">{{ trans('lavero-admin-wafu::wafu.rules') }}</th>
                                                        </tr>
                                                    </thead>
                                                    <tbody>
                                                        @foreach($remoteRules['pattern_counts'] as $setName => $setCount)
                                                            <tr>
                                                                <td class="ps-3"><code class="la-code">{{ $setName }}</code></td>
                                                                <td class="text-end pe-3 la-tabular">{{ $setCount }}</td>
                                                            </tr>
                                                        @endforeach
                                                    </tbody>
                                                </table>
                                            </div>
                                        </div>
                                    </div>
                                @endif
                            </div>
                        </div>
                    @else
                        <div class="la-empty">
                            <div class="la-empty__icon"><i class="icon-cloud-download-alt"></i></div>
                            <div class="la-empty__title">{{ trans('lavero-admin-wafu::wafu.remote_rules_none_loaded') }}</div>
                        </div>
                    @endif
                @else
                    <div class="la-empty">
                        <div class="la-empty__icon"><i class="icon-cloud-download-alt"></i></div>
                        <div class="la-empty__title">{{ trans('lavero-admin-wafu::wafu.no_remote_rules') }}</div>
                        <a href="{{ admin_url('wafu/settings') }}" class="btn btn-sm btn-outline-primary mt-1">{{ trans('lavero-admin-wafu::wafu.settings') }}</a>
                    </div>
                @endif
            </div>
        </div>
    </div>

    <script type="application/json" id="wafu-builder-data">{!! $builderJson !!}</script>
    <script type="application/json" id="wafu-module-labels">{!! json_encode($moduleLabels, JSON_HEX_TAG | JSON_HEX_APOS | JSON_HEX_AMP | JSON_HEX_QUOT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES) !!}</script>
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
    border-radius: var(--la-radius-md);
}
.wafu-center .wafu-callout {
    display: flex;
    align-items: center;
    padding: 10px 14px;
    border-radius: var(--la-radius-md);
    border: 1px solid var(--la-border);
    font-size: 0.85rem;
}
.wafu-center .wafu-callout--warning {
    background-color: var(--la-warning-soft-bg);
    border-color: var(--la-warning-soft-border);
    color: var(--la-warning-soft-text);
}
.wafu-center .wafu-callout--info {
    background-color: var(--la-info-soft-bg);
    border-color: var(--la-info-soft-border);
    color: var(--la-info-soft-text);
}
.wafu-center .wafu-callout--danger {
    background-color: var(--la-danger-soft-bg);
    border-color: var(--la-danger-soft-border);
    color: var(--la-danger-soft-text);
}
.wafu-center .wafu-timeline {
    display: flex;
    align-items: flex-end;
    gap: 4px;
    height: 112px;
    overflow-x: auto;
    padding-bottom: 4px;
}
.wafu-center .wafu-timeline__col {
    flex: 1 1 0;
    min-width: 24px;
    height: 100%;
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 4px;
}
.wafu-center .wafu-timeline__track {
    flex: 1 1 auto;
    width: 100%;
    display: flex;
    align-items: flex-end;
    justify-content: center;
}
.wafu-center .wafu-timeline__bar {
    width: 100%;
    max-width: 26px;
    background: var(--la-border);
    border-radius: 4px 4px 2px 2px;
    transition: height 0.2s ease, background-color 0.15s ease;
}
.wafu-center .wafu-timeline__bar.has-value {
    background: var(--la-primary-active);
}
.wafu-center .wafu-timeline__label {
    font-size: 0.65rem;
    color: var(--la-text-muted);
    white-space: nowrap;
}
.wafu-center .wafu-example-btn {
    font-size: 0.75rem;
}
.wafu-center .wafu-rule-card {
    background-color: var(--la-surface-subtle);
    border: 1px solid var(--la-border);
    border-radius: var(--la-radius-md);
    padding: var(--la-space-4);
    display: flex;
    flex-direction: column;
    gap: var(--la-space-3);
}
.wafu-center .wafu-rule-card.is-disabled .wafu-rule-title {
    color: var(--la-text-secondary);
}
.wafu-center .wafu-rule-card.is-disabled .la-kpi-icon {
    filter: grayscale(0.75);
    opacity: 0.7;
}
.wafu-center .wafu-rule-head {
    display: flex;
    align-items: flex-start;
    gap: var(--la-space-3);
}
.wafu-center .wafu-rule-heading {
    flex: 1 1 auto;
    min-width: 0;
}
.wafu-center .wafu-rule-toggle-form {
    flex: 0 0 auto;
}
.wafu-center .wafu-rule-controls {
    display: flex;
    flex-wrap: wrap;
    align-items: flex-end;
    gap: var(--la-space-3);
    padding-top: var(--la-space-3);
    border-top: 1px solid var(--la-border);
}
.wafu-center .wafu-control {
    display: flex;
    flex-direction: column;
    gap: 4px;
    flex: 0 1 190px;
    min-width: 140px;
}
.wafu-center .wafu-control--narrow {
    flex: 0 1 130px;
}
.wafu-center .wafu-control--grow {
    flex: 1 1 300px;
}
.wafu-center .wafu-control--action {
    margin-left: auto;
    flex: 0 0 auto;
    min-width: 0;
}
.wafu-center .wafu-control .form-label {
    margin-bottom: 0;
    font-size: 0.75rem;
    color: var(--la-text-secondary);
}
.wafu-center .wafu-chip-check {
    --bs-btn-padding-y: 0.18rem;
    --bs-btn-padding-x: 0.55rem;
    --bs-btn-font-size: 0.75rem;
}
.wafu-center .btn-check:checked + .wafu-chip-check {
    background: var(--la-primary);
    border-color: var(--la-primary-active);
    color: var(--la-primary-ink);
}
.wafu-center .btn-check:focus-visible + .wafu-chip-check {
    box-shadow: 0 0 0 3px var(--la-focus-ring);
}
.wafu-center .wafu-rule-section {
    display: flex;
    flex-direction: column;
    gap: var(--la-space-2);
    padding-top: var(--la-space-3);
    border-top: 1px solid var(--la-border);
}
.wafu-center .wafu-rule-section--inline {
    flex-direction: row;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: var(--la-space-3);
}
.wafu-center .wafu-section-head {
    display: flex;
    align-items: center;
    gap: 8px;
}
.wafu-center .wafu-section-title {
    font-size: 0.75rem;
    font-weight: 600;
    letter-spacing: 0.04em;
    text-transform: uppercase;
    color: var(--la-text-secondary);
}
.wafu-center .wafu-section-label {
    font-size: 0.8125rem;
    color: var(--la-text-secondary);
    margin-bottom: 4px;
}
.wafu-center .wafu-rule-list {
    display: flex;
    flex-direction: column;
    gap: 6px;
    margin-bottom: 8px;
}
.wafu-center .wafu-builtin-list {
    max-height: 320px;
    overflow-y: auto;
    padding-right: 2px;
}
.wafu-center .wafu-rule-item {
    background-color: var(--la-surface-elevated);
    border: 1px solid var(--la-border);
    border-radius: var(--la-radius-sm);
    padding: 5px 6px 5px 10px;
}
.wafu-center .wafu-rule-item.is-disabled {
    opacity: 0.78;
}
.wafu-center .wafu-rule-item-main {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
}
.wafu-center .wafu-rule-code {
    flex: 1 1 200px;
    min-width: 0;
    background: transparent;
    border: 0;
    padding: 0;
    overflow-wrap: anywhere;
}
.wafu-center .wafu-rule-edit {
    margin-top: 8px;
}
.wafu-center .wafu-add-rule {
    max-width: 540px;
}
.wafu-center .wafu-empty-line {
    font-size: 0.8125rem;
    color: var(--la-text-secondary);
    padding: 2px 0 6px;
}
.wafu-center .wafu-builtin {
    margin-top: 2px;
}
.wafu-center .wafu-builtin summary {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    cursor: pointer;
    list-style: none;
    font-size: 0.8125rem;
    color: var(--la-text-secondary);
}
.wafu-center .wafu-builtin summary::-webkit-details-marker {
    display: none;
}
.wafu-center .wafu-builtin summary:hover {
    color: var(--la-text-strong);
}
.wafu-center .wafu-builtin-caret {
    transition: transform 0.15s ease;
}
.wafu-center .wafu-builtin[open] .wafu-builtin-caret {
    transform: rotate(90deg);
}
.wafu-center .wafu-builtin-panel {
    margin-top: 10px;
}
@media (max-width: 767.98px) {
    .wafu-center .card-body {
        padding: var(--la-space-3);
    }
    .wafu-center .wafu-rule-card {
        padding: var(--la-space-3);
    }
    .wafu-center .wafu-rule-head {
        flex-wrap: wrap;
    }
    .wafu-center .wafu-rule-toggle-form {
        margin-left: auto;
    }
    .wafu-center .wafu-control,
    .wafu-center .wafu-control--narrow,
    .wafu-center .wafu-control--grow {
        flex: 1 1 100%;
    }
    .wafu-center .wafu-control--action {
        margin-left: 0;
    }
    .wafu-center .wafu-add-rule {
        max-width: none;
    }
}
</style>

<script>
(function () {
    var moduleLabels = {};

    function buildEl(tag, className, text) {
        var node = document.createElement(tag);
        if (className) {
            node.className = className;
        }
        if (typeof text === 'string' && text !== '') {
            node.textContent = text;
        }
        return node;
    }

    function renderDryRun(target, data, root) {
        target.classList.remove('d-none');
        target.textContent = '';

        if (!data || !data.ok) {
            var errorText = (data && data.error) ? String(data.error) : root.getAttribute('data-dry-run-failed');
            target.appendChild(buildEl('div', 'wafu-callout wafu-callout--danger', errorText));
            return;
        }

        var summary = buildEl('div', 'wafu-callout wafu-callout--info');
        var wrapText = buildEl('span', '');
        wrapText.appendChild(buildEl('strong', '', root.getAttribute('data-dry-run-result') + ': '));
        wrapText.appendChild(document.createTextNode(
            data.matched_events + ' ' + root.getAttribute('data-matched-events') + ', ' +
            data.unique_ips + ' ' + root.getAttribute('data-unique-ips')
        ));
        summary.appendChild(wrapText);
        target.appendChild(summary);

        var samples = Array.isArray(data.samples) ? data.samples : [];
        if (samples.length === 0) {
            target.appendChild(buildEl('div', 'text-muted mt-2', root.getAttribute('data-dry-run-samples-empty')));
            return;
        }

        var wrap = buildEl('div', 'mt-2');
        wrap.appendChild(buildEl('div', 'fw-semibold mb-1', root.getAttribute('data-dry-run-samples')));
        var list = buildEl('ul', 'list-unstyled d-flex flex-column gap-1 mb-0');
        samples.forEach(function (sample) {
            var item = buildEl('li', 'd-flex flex-wrap align-items-center gap-2');
            item.appendChild(buildEl('code', 'la-code', String(sample.method || '') + ' ' + String(sample.uri || '')));
            item.appendChild(buildEl('span', 'text-muted small la-tabular', String(sample.ip || '')));
            var modKey2 = String(sample.module || '');
            item.appendChild(buildEl('span', 'la-badge la-badge--neutral', moduleLabels[modKey2] || modKey2));
            list.appendChild(item);
        });
        wrap.appendChild(list);
        target.appendChild(wrap);
    }

    function runDryRun(url, csrf, payload, outputEl, root) {
        outputEl.classList.remove('d-none');
        outputEl.textContent = '';
        outputEl.appendChild(buildEl('span', 'text-muted', root.getAttribute('data-checking') + '...'));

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
            .then(function (data) { renderDryRun(outputEl, data, root); })
            .catch(function () {
                renderDryRun(outputEl, { ok: false, error: root.getAttribute('data-request-failed') }, root);
            });
    }

    function escapeRegex(value) {
        return value.replace(/[.*+?^${}()|[\]\\=!<>|:#-]/g, '\\$&');
    }

    function normalizeUriPrefix(value) {
        var trimmed = value.trim();
        if (trimmed === '' || /[\x00-\x1F\x7F]/.test(trimmed)) {
            return '';
        }
        if (trimmed.indexOf('?') !== -1 || trimmed.indexOf('#') !== -1) {
            return '';
        }
        if (trimmed.charAt(0) !== '/') {
            trimmed = '/' + trimmed;
        }
        return trimmed.slice(0, 255);
    }

    function normalizeRegexInput(value) {
        var trimmed = value.trim();
        if (trimmed === '') {
            return '';
        }
        var first = trimmed.charAt(0);
        if (first === '/' || first === '#') {
            return trimmed;
        }
        return '#' + trimmed + '#';
    }

    function buildSafePattern(matchType, value) {
        var trimmed = value.trim();
        if (trimmed === '') {
            return '';
        }
        if (matchType === 'contains') {
            return '#' + escapeRegex(trimmed) + '#i';
        }
        if (matchType === 'prefix') {
            return '#^' + escapeRegex(trimmed) + '#i';
        }
        if (matchType === 'exact') {
            return '#^' + escapeRegex(trimmed) + '$#i';
        }
        if (matchType === 'regex') {
            return normalizeRegexInput(trimmed);
        }
        return '';
    }

    function validateRegex(pattern) {
        if (pattern === '') {
            return false;
        }
        var delimiter = pattern.charAt(0);
        if (delimiter !== '/' && delimiter !== '#') {
            return false;
        }
        var last = pattern.lastIndexOf(delimiter);
        if (last <= 0) {
            return false;
        }
        var body = pattern.slice(1, last);
        var flags = pattern.slice(last + 1);
        if (body === '') {
            return false;
        }
        if (!/^[a-zA-Z]*$/.test(flags)) {
            return false;
        }
        var jsFlags = '';
        ['i', 'm', 's', 'u'].forEach(function (flag) {
            if (flags.indexOf(flag) !== -1) {
                jsFlags += flag;
            }
        });
        var unsupported = flags.replace(/[imsu]/g, '');
        if (unsupported !== '') {
            return true;
        }
        try {
            new RegExp(body, jsFlags);
            return true;
        } catch (e) {
            return false;
        }
    }

    function initWafuCenter() {
        document.querySelectorAll('.wafu-center[data-wafu-center-initialized="0"]').forEach(function (root) {
            root.setAttribute('data-wafu-center-initialized', '1');
            var url = root.getAttribute('data-dry-run-url');
            var csrf = root.getAttribute('data-csrf');

            var labelsNode = root.querySelector('#wafu-module-labels');
            if (labelsNode) {
                try {
                    moduleLabels = JSON.parse(labelsNode.textContent) || {};
                } catch (e) {
                    moduleLabels = {};
                }
            }

            // Subnav tabs switching
            root.querySelectorAll('[data-center-tab]').forEach(function (btn) {
                btn.addEventListener('click', function () {
                    var target = btn.getAttribute('data-center-tab');
                    root.setAttribute('data-active-tab', target);

                    root.querySelectorAll('[data-center-tab]').forEach(function (b) {
                        var active = b === btn;
                        b.classList.toggle('is-active', active);
                        b.setAttribute('aria-selected', active ? 'true' : 'false');
                    });
                    root.querySelectorAll('[data-center-panel]').forEach(function (panel) {
                        panel.classList.toggle('d-none', panel.getAttribute('data-center-panel') !== target);
                    });

                    try {
                        var nextUrl = new URL(window.location.href);
                        nextUrl.searchParams.set('tab', target);
                        window.history.replaceState({}, '', nextUrl.toString());
                    } catch (e) {
                    }
                });
            });

            // Module filter & search
            var activeModFilter = 'all';
            var modSearchInput = root.querySelector('#wafu-module-search');
            function applyModuleFilters() {
                var query = modSearchInput ? modSearchInput.value.toLowerCase().trim() : '';
                root.querySelectorAll('[data-rule-module]').forEach(function (card) {
                    var enabled = card.getAttribute('data-module-enabled') === '1';
                    var customCount = parseInt(card.getAttribute('data-module-custom') || '0', 10);
                    var haystack = card.getAttribute('data-module-search') || '';
                    var matchFilter = activeModFilter === 'all'
                        || (activeModFilter === 'enabled' && enabled)
                        || (activeModFilter === 'disabled' && !enabled)
                        || (activeModFilter === 'custom' && customCount > 0);
                    var matchQuery = query === '' || haystack.indexOf(query) !== -1;
                    card.classList.toggle('d-none', !(matchFilter && matchQuery));
                });
            }
            root.querySelectorAll('[data-module-filter]').forEach(function (btn) {
                btn.addEventListener('click', function () {
                    activeModFilter = btn.getAttribute('data-module-filter') || 'all';
                    root.querySelectorAll('[data-module-filter]').forEach(function (b) {
                        b.classList.toggle('is-active', b === btn);
                    });
                    applyModuleFilters();
                });
            });
            if (modSearchInput) {
                modSearchInput.addEventListener('input', applyModuleFilters);
            }

            // Built-in signature search inside each module
            root.querySelectorAll('.wafu-builtin-search').forEach(function (input) {
                input.addEventListener('input', function () {
                    var panel = input.closest('.wafu-builtin-panel');
                    if (!panel) return;
                    var q = input.value.toLowerCase().trim();
                    panel.querySelectorAll('[data-builtin-text]').forEach(function (row) {
                        var text = row.getAttribute('data-builtin-text') || '';
                        row.classList.toggle('d-none', q !== '' && text.indexOf(q) === -1);
                    });
                });
            });

            root.querySelectorAll('.wafu-confirm-form').forEach(function (form) {
                form.addEventListener('submit', function (event) {
                    var message = form.getAttribute('data-confirm');
                    if (message && !window.confirm(message)) {
                        event.preventDefault();
                    }
                });
            });

            root.querySelectorAll('.wafu-rule-edit-toggle').forEach(function (btn) {
                btn.addEventListener('click', function () {
                    var item = btn.closest('.wafu-rule-item');
                    var editForm = item ? item.querySelector('.wafu-rule-edit') : null;
                    if (!editForm) return;
                    var willOpen = editForm.classList.contains('d-none');
                    root.querySelectorAll('.wafu-rule-edit:not(.d-none)').forEach(function (openForm) {
                        openForm.classList.add('d-none');
                        var openItem = openForm.closest('.wafu-rule-item');
                        var openToggle = openItem ? openItem.querySelector('.wafu-rule-edit-toggle') : null;
                        if (openToggle) {
                            openToggle.setAttribute('aria-expanded', 'false');
                        }
                    });
                    if (willOpen) {
                        editForm.classList.remove('d-none');
                        btn.setAttribute('aria-expanded', 'true');
                        var input = editForm.querySelector('input[name="value"], input[name="replacement"]');
                        if (input) {
                            input.focus();
                            input.select();
                        }
                    }
                });
            });

            root.querySelectorAll('.wafu-rule-edit-cancel').forEach(function (btn) {
                btn.addEventListener('click', function () {
                    var editForm = btn.closest('.wafu-rule-edit');
                    if (!editForm) return;
                    editForm.classList.add('d-none');
                    var item = editForm.closest('.wafu-rule-item');
                    var toggle = item ? item.querySelector('.wafu-rule-edit-toggle') : null;
                    if (toggle) {
                        toggle.setAttribute('aria-expanded', 'false');
                        toggle.focus();
                    }
                });
            });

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
                    }, out, root);
                });
            });

            var builderForm = root.querySelector('#wafu-rule-builder-form');
            var builderDataNode = root.querySelector('#wafu-builder-data');
            if (!builderForm) {
                return;
            }

            var modules = {};
            try {
                var parsed = builderDataNode ? JSON.parse(builderDataNode.textContent) : {};
                modules = parsed.modules || {};
            } catch (e) {
                modules = {};
            }

            var moduleSelect = builderForm.querySelector('#wafu-builder-module') || builderForm.querySelector('[name="module"]');
            var matchSelect = builderForm.querySelector('#wafu-builder-match-type') || builderForm.querySelector('[name="match_type"]');
            var valueInput = builderForm.querySelector('#wafu-builder-value') || builderForm.querySelector('[name="value"]');
            var moduleDesc = builderForm.querySelector('#wafu-builder-module-desc');
            var prefixHint = builderForm.querySelector('#wafu-builder-prefix-hint');
            var previewCode = builderForm.querySelector('#wafu-builder-preview-code');
            var previewStatus = builderForm.querySelector('#wafu-builder-preview-status');
            var examplesWrap = builderForm.querySelector('#wafu-builder-examples');
            var builderBtn = builderForm.querySelector('#wafu-builder-dry-run');
            var builderOut = builderForm.querySelector('#wafu-builder-dry-run-output');
            var daysSelect = builderForm.querySelector('#wafu-builder-days');

            function updateModuleUi() {
                var modKey = moduleSelect ? moduleSelect.value : '';
                var isUri = modKey === 'uri_rules';
                var meta = modules[modKey] || {};

                if (moduleDesc) {
                    moduleDesc.textContent = meta.description || '';
                }

                if (matchSelect) {
                    var prefixOption = matchSelect.querySelector('option[value="prefix"]');
                    if (prefixOption) {
                        prefixOption.disabled = !isUri;
                        if (!isUri && matchSelect.value === 'prefix') {
                            matchSelect.value = 'contains';
                        }
                    }
                }
                if (prefixHint) {
                    prefixHint.classList.toggle('d-none', isUri);
                }

                if (examplesWrap) {
                    examplesWrap.textContent = '';
                    var examples = Array.isArray(meta.examples) ? meta.examples : [];
                    examples.forEach(function (example) {
                        var btn = buildEl('button', 'btn btn-sm btn-outline-secondary wafu-example-btn py-0 px-2', String(example));
                        btn.type = 'button';
                        btn.addEventListener('click', function () {
                            if (valueInput) {
                                valueInput.value = String(example);
                                valueInput.dispatchEvent(new Event('input'));
                                valueInput.focus();
                            }
                        });
                        examplesWrap.appendChild(btn);
                    });
                }
                updatePreview();
            }

            function updatePreview() {
                if (!previewCode || !previewStatus) {
                    return;
                }
                var modKey = moduleSelect ? moduleSelect.value : '';
                var matchType = matchSelect ? matchSelect.value : 'contains';
                var value = valueInput ? valueInput.value : '';
                var trimmed = value.trim();

                previewStatus.textContent = '';
                previewStatus.className = 'mt-1';

                if (trimmed === '') {
                    previewCode.textContent = '';
                    previewStatus.classList.add('text-muted');
                    previewStatus.textContent = root.getAttribute('data-builder-invalid-value');
                    return;
                }

                if (modKey === 'uri_rules' && matchType === 'prefix') {
                    var prefix = normalizeUriPrefix(trimmed);
                    previewCode.textContent = prefix;
                    var template = root.getAttribute('data-builder-prefix-preview') || '__PREFIX__';
                    if (prefix === '') {
                        previewStatus.classList.add('text-danger');
                        previewStatus.textContent = root.getAttribute('data-builder-live-invalid');
                    } else {
                        previewStatus.classList.add('text-success');
                        previewStatus.textContent = template.replace('__PREFIX__', prefix);
                    }
                    return;
                }

                var pattern = buildSafePattern(matchType, trimmed);
                previewCode.textContent = pattern;
                var valid = validateRegex(pattern);
                previewStatus.classList.add(valid ? 'text-success' : 'text-danger');
                previewStatus.textContent = valid
                    ? root.getAttribute('data-builder-live-valid')
                    : root.getAttribute('data-builder-live-invalid');
            }

            if (moduleSelect) {
                moduleSelect.addEventListener('change', updateModuleUi);
            }
            if (matchSelect) {
                matchSelect.addEventListener('change', updatePreview);
            }
            if (valueInput) {
                valueInput.addEventListener('input', updatePreview);
            }

            if (builderBtn && builderOut) {
                builderBtn.addEventListener('click', function () {
                    var modKey = moduleSelect ? moduleSelect.value : '';
                    var matchType = matchSelect ? matchSelect.value : 'contains';
                    var val = valueInput ? valueInput.value.trim() : '';
                    if (val === '') {
                        builderOut.classList.remove('d-none');
                        builderOut.textContent = '';
                        builderOut.appendChild(buildEl('div', 'wafu-callout wafu-callout--danger', root.getAttribute('data-builder-invalid-value')));
                        return;
                    }
                    runDryRun(url, csrf, {
                        type: modKey === 'uri_rules' && matchType === 'prefix' ? 'uri_deny_prefix' : 'custom_pattern',
                        module: modKey,
                        match_type: matchType,
                        rule_value: val,
                        days: daysSelect ? parseInt(daysSelect.value, 10) : 30
                    }, builderOut, root);
                });
            }

            updateModuleUi();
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
