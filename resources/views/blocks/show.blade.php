@php
    $risk = $dossier['risk'] ?? ['score' => 0, 'level' => 'low', 'badge' => 'secondary', 'factors' => []];
    $riskBadge = $risk['badge'] === 'secondary' ? 'neutral' : $risk['badge'];
    $riskIcon = match ($risk['badge']) {
        'danger'  => 'danger',
        'warning' => 'warning',
        'info'    => 'info',
        default   => 'primary',
    };
    $totals = $dossier['totals'] ?? [];
    $eventsTotal = (int) ($totals['events'] ?? 0);
    $eventsSampled = (int) ($totals['events_sampled'] ?? $eventsTotal);
    $journalsTotal = (int) ($totals['journals'] ?? 0);
    $journalsSampled = (int) ($totals['journals_sampled'] ?? $journalsTotal);
    $postBlockEvents = (int) ($dossier['post_block_events'] ?? 0);
    $peakBurst5m = (int) ($dossier['peak_burst_5m'] ?? 0);
    $activeSpan = (string) ($dossier['active_span'] ?? '—');
    $network = $dossier['network'] ?? ['ip_version' => 'Unknown', 'scope' => 'private', 'cidr_hosts' => null, 'overlapping_blocks' => []];
    $overlapping = (array) ($network['overlapping_blocks'] ?? []);
    $verdict = $dossier['verdict'] ?? ['key' => 'suspicious', 'badge' => 'info'];
    $vectors = $dossier['vectors'] ?? [];
    $topUris = $dossier['top_uris'] ?? [];
    $topReasons = $dossier['top_reasons'] ?? [];
    $activityBuckets = $dossier['activity_buckets'] ?? [];
    $userAgents = $dossier['user_agents'] ?? [];
    $methods = $dossier['methods'] ?? [];
    $statuses = $dossier['statuses'] ?? [];
    $neighbors = $dossier['subnet_neighbors'] ?? [];
    $evidenceSamples = $dossier['evidence_samples'] ?? [];
    $events = $dossier['events'] ?? collect();
    $journals = $dossier['journals'] ?? collect();
    $subnet = $dossier['subnet'] ?? null;
    $blockIp = (string) $block->ip;
    $moduleLabels = $moduleLabels ?? [];
    $exportJson = json_encode(
        $dossier['export_report'] ?? [],
        JSON_HEX_TAG | JSON_HEX_APOS | JSON_HEX_AMP | JSON_HEX_QUOT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES
    );
    $moduleColors = [
        'sql_injection'    => 'danger',
        'xss'              => 'warning',
        'rce'              => 'danger',
        'lfi'              => 'danger',
        'path_traversal'   => 'warning',
        'bad_bots'         => 'neutral',
        'ip_blocklist'     => 'danger',
        'rate_limit'       => 'info',
        'not_found_abuse'  => 'neutral',
        'method_allowlist' => 'primary-soft',
        'uri_rules'        => 'neutral',
        'access_log'       => 'neutral',
    ];
    $methodColors = [
        'GET'    => 'success',
        'POST'   => 'primary-soft',
        'PUT'    => 'warning',
        'DELETE' => 'danger',
        'PATCH'  => 'info',
        'HEAD'   => 'neutral',
    ];
@endphp

<div class="wafu-dossier d-flex flex-column gap-3"
     data-wafu-dossier-initialized="0"
     data-copied-text="{{ trans('lavero-admin-wafu::wafu.copied') }}"
     data-block-target="{{ $blockIp }}">

    {{-- Two-Zone Hero Header Card --}}
    <div class="card">
        <div class="card-body d-flex flex-wrap align-items-center justify-content-between gap-3">
            <div class="d-flex flex-column gap-2 min-w-0">
                <div class="d-flex flex-wrap align-items-center gap-2">
                    <code class="la-code fs-5 px-2 py-1">{{ $blockIp }}</code>
                    <button type="button" class="btn btn-sm btn-outline-secondary wafu-copy-btn" data-copy="{{ $blockIp }}" title="{{ trans('lavero-admin-wafu::wafu.copy_pattern') }}">
                        <i class="icon-copy me-1"></i>{{ trans('lavero-admin-wafu::wafu.copy_pattern') }}
                    </button>
                    @if($block->is_blocked)
                        <span class="la-pill"><span class="la-dot la-dot--danger"></span>{{ strtoupper(trans('lavero-admin-wafu::wafu.blocked')) }}</span>
                    @else
                        <span class="la-pill"><span class="la-dot la-dot--success"></span>{{ strtoupper(trans('lavero-admin-wafu::wafu.unblocked')) }}</span>
                    @endif
                    <span class="la-badge la-badge--{{ $riskBadge }} la-tabular">
                        {{ trans('lavero-admin-wafu::wafu.risk_score') }}: {{ $risk['score'] }}/100 ({{ trans('lavero-admin-wafu::wafu.severity_' . $risk['level']) }})
                    </span>
                    <span class="la-badge la-badge--neutral">
                        {{ $network['ip_version'] }} &middot; {{ $dossier['is_cidr'] ? 'CIDR' : 'IP' }}
                    </span>
                    <span class="la-badge la-badge--{{ $dossier['is_auto_block'] ? 'warning' : 'info' }}">
                        {{ $dossier['is_auto_block'] ? trans('lavero-admin-wafu::wafu.block_type_auto') : trans('lavero-admin-wafu::wafu.block_type_manual') }}
                    </span>
                    @if($isWhitelisted)
                        <span class="la-badge la-badge--success">{{ trans('lavero-admin-wafu::wafu.whitelisted_badge') }}</span>
                    @endif
                </div>
            </div>

            <div class="d-flex flex-wrap align-items-center gap-2">
                <form action="{{ route('wafu.ip.toggle') }}" method="POST" class="d-inline">
                    @csrf
                    <input type="hidden" name="ip" value="{{ $blockIp }}">
                    <input type="hidden" name="reason" value="Toggled from block dossier #{{ $block->id }}">
                    <button type="submit" class="btn btn-sm {{ $block->is_blocked ? 'btn-soft-success' : 'btn-danger' }}">
                        <i class="icon-{{ $block->is_blocked ? 'unlock' : 'ban' }} me-1"></i>
                        {{ $block->is_blocked ? trans('lavero-admin-wafu::wafu.unblock') : trans('lavero-admin-wafu::wafu.block') }}
                    </button>
                </form>

                @if(!$dossier['is_cidr'] && !$isWhitelisted)
                    <form action="{{ route('wafu.event.whitelist_ip') }}" method="POST" class="d-inline">
                        @csrf
                        <input type="hidden" name="ip" value="{{ $blockIp }}">
                        <button type="submit" class="btn btn-sm btn-soft-primary">
                            <i class="icon-check-circle me-1"></i>{{ trans('lavero-admin-wafu::wafu.whitelist_ip') }}
                        </button>
                    </form>
                @endif

                <button type="button" class="btn btn-sm btn-outline-secondary" id="wafu-copy-report-btn">
                    <i class="icon-clipboard me-1"></i>{{ trans('lavero-admin-wafu::wafu.copy_report') }}
                </button>
                <button type="button" class="btn btn-sm btn-outline-secondary" id="wafu-export-json-btn">
                    <i class="icon-download me-1"></i>{{ trans('lavero-admin-wafu::wafu.export_json') }}
                </button>
                <a href="{{ admin_url('wafu/blocks/' . $block->id . '/edit') }}" class="btn btn-sm btn-outline-secondary">
                    <i class="icon-edit me-1"></i>{{ trans('admin.edit') }}
                </a>
                <a href="{{ admin_url('wafu/center') }}" class="btn btn-sm btn-outline-secondary">
                    <i class="icon-shield-alt me-1"></i>{{ trans('lavero-admin-wafu::wafu.security_center') }}
                </a>
                <a href="{{ admin_url('wafu/blocks') }}" class="btn btn-sm btn-secondary">
                    <i class="icon-arrow-left me-1"></i>{{ trans('admin.list') }}
                </a>
            </div>
        </div>

        {{-- Verdict & Investigation Strip --}}
        <div class="card-body border-top py-3 d-flex flex-column gap-2" style="background: var(--la-surface-subtle); border-bottom-left-radius: var(--la-radius-lg); border-bottom-right-radius: var(--la-radius-lg);">
            <div class="d-flex flex-wrap align-items-center gap-2 small">
                <span class="la-badge la-badge--{{ $verdict['badge'] }}">
                    <i class="icon-shield-alt"></i>{{ trans('lavero-admin-wafu::wafu.verdict_' . $verdict['key']) }}
                </span>

                @if($postBlockEvents > 0)
                    <span class="la-badge la-badge--warning la-tabular">
                        {{ trans('lavero-admin-wafu::wafu.post_block_hits', ['count' => $postBlockEvents]) }}
                    </span>
                @elseif($block->is_blocked)
                    <span class="la-badge la-badge--success">
                        {{ trans('lavero-admin-wafu::wafu.silent_since_block') }}
                    </span>
                @endif

                <span class="la-badge la-badge--neutral la-tabular">
                    {{ trans('lavero-admin-wafu::wafu.peak_burst_5m') }}: {{ $peakBurst5m }}
                </span>
                <span class="la-badge la-badge--neutral la-tabular">
                    {{ trans('lavero-admin-wafu::wafu.active_span') }}: {{ $activeSpan }}
                </span>
                <span class="la-badge la-badge--neutral">
                    {{ trans('lavero-admin-wafu::wafu.ip_scope_' . $network['scope']) }}
                    @if($network['cidr_hosts'])
                        &middot; {{ trans('lavero-admin-wafu::wafu.cidr_capacity') }}: {{ $network['cidr_hosts'] }}
                    @endif
                </span>
            </div>

            <div class="d-flex flex-wrap align-items-center justify-content-between gap-2 small text-muted">
                <div class="d-flex flex-wrap align-items-center gap-2 flex-grow-1 min-w-0">
                    <span id="wafu-reason-display" class="d-inline-flex flex-wrap align-items-center gap-1">
                        <strong>{{ trans('lavero-admin-wafu::wafu.reason') }}:</strong>
                        <span>{{ $block->reason ?: '—' }}</span>
                        <button type="button" class="la-row-btn ms-1" id="wafu-reason-edit-btn" style="width: 24px; height: 24px;" title="{{ trans('lavero-admin-wafu::wafu.edit_reason') }}" aria-label="{{ trans('lavero-admin-wafu::wafu.edit_reason') }}">
                            <i class="icon-pencil-alt" style="font-size: 0.7rem;"></i>
                        </button>
                    </span>

                    <form action="{{ route('wafu.blocks.reason', $block->id) }}" method="POST" id="wafu-reason-edit-form" class="d-none d-inline-flex flex-wrap align-items-center gap-1 flex-grow-1" style="max-width: 560px;">
                        @csrf
                        <input type="text" name="reason" value="{{ $block->reason }}" maxlength="255" class="form-control form-control-sm" aria-label="{{ trans('lavero-admin-wafu::wafu.edit_reason') }}">
                        <button type="submit" class="btn btn-sm btn-primary">{{ trans('lavero-admin-wafu::wafu.save_rule') }}</button>
                        <button type="button" class="btn btn-sm btn-outline-secondary" id="wafu-reason-cancel-btn">{{ trans('lavero-admin-wafu::wafu.close') }}</button>
                    </form>
                </div>

                <div class="text-nowrap">
                    <strong>{{ trans('lavero-admin-wafu::wafu.blocked_at') }}:</strong>
                    <span class="la-tabular">{{ $block->blocked_at ? $block->blocked_at->format('Y-m-d H:i:s') : '—' }}</span>
                    @if($block->unblocked_at)
                        <span class="mx-2">&middot;</span>
                        <strong>{{ trans('lavero-admin-wafu::wafu.unblocked_at') }}:</strong>
                        <span class="la-tabular">{{ $block->unblocked_at->format('Y-m-d H:i:s') }}</span>
                    @endif
                    <span class="mx-2">&middot;</span>
                    <strong>{{ trans('lavero-admin-wafu::wafu.duration') }}:</strong>
                    <span class="la-tabular">{{ $dossier['duration'] }}</span>
                </div>
            </div>

            @if(!empty($overlapping))
                <div class="d-flex flex-wrap align-items-center gap-2 small">
                    <span class="text-muted">{{ trans('lavero-admin-wafu::wafu.overlapping_blocks') }}:</span>
                    @foreach($overlapping as $ov)
                        <a href="{{ admin_url('wafu/blocks/' . $ov['id']) }}" class="text-decoration-none">
                            <span class="la-badge la-badge--{{ $ov['is_blocked'] ? 'danger' : 'neutral' }}">
                                <i class="icon-link"></i>{{ $ov['ip'] }}
                            </span>
                        </a>
                    @endforeach
                </div>
            @endif
        </div>
    </div>

    {{-- KPI Row --}}
    <div class="row g-3">
        <div class="col-6 col-xl-3">
            <div class="la-kpi">
                <div class="la-kpi__top">
                    <span class="la-kpi__label">{{ trans('lavero-admin-wafu::wafu.risk_score') }}</span>
                    <div class="la-kpi-icon la-kpi-icon--{{ $riskIcon }}">
                        <i class="icon-shield-alt"></i>
                    </div>
                </div>
                <div class="la-kpi__value">{{ $risk['score'] }}<span class="fs-6 text-muted fw-normal"> / 100</span></div>
                <div class="progress wafu-progress wafu-progress--thin">
                    <div class="progress-bar bg-{{ $risk['badge'] === 'danger' ? 'danger' : ($risk['badge'] === 'warning' ? 'warning' : ($risk['badge'] === 'info' ? 'info' : 'secondary')) }}"
                         role="progressbar"
                         style="width: {{ max(2, (int) $risk['score']) }}%"></div>
                </div>
                <div class="la-kpi__meta">{{ trans('lavero-admin-wafu::wafu.severity_' . $risk['level']) }}</div>
            </div>
        </div>

        <div class="col-6 col-xl-3">
            <div class="la-kpi">
                <div class="la-kpi__top">
                    <span class="la-kpi__label">{{ trans('lavero-admin-wafu::wafu.total_events') }}</span>
                    <div class="la-kpi-icon la-kpi-icon--info">
                        <i class="icon-list"></i>
                    </div>
                </div>
                <div class="la-kpi__value">{{ $eventsTotal }}</div>
                <div class="la-kpi__meta">
                    {{ trans('lavero-admin-wafu::wafu.blocked') }}: {{ $totals['blocked'] ?? 0 }}
                    &middot; Report: {{ $totals['report'] ?? 0 }}
                </div>
            </div>
        </div>

        <div class="col-6 col-xl-3">
            <div class="la-kpi">
                <div class="la-kpi__top">
                    <span class="la-kpi__label">{{ trans('lavero-admin-wafu::wafu.journal_entries') }}</span>
                    <div class="la-kpi-icon la-kpi-icon--warning">
                        <i class="icon-book"></i>
                    </div>
                </div>
                <div class="la-kpi__value">{{ $journalsTotal }}</div>
                <div class="la-kpi__meta">
                    {{ trans('lavero-admin-wafu::wafu.unique_ips') }}: {{ $totals['unique_ips'] ?? 0 }}
                </div>
            </div>
        </div>

        <div class="col-6 col-xl-3">
            <div class="la-kpi">
                <div class="la-kpi__top">
                    <span class="la-kpi__label">{{ trans('lavero-admin-wafu::wafu.unique_uris_vectors') }}</span>
                    <div class="la-kpi-icon la-kpi-icon--primary">
                        <i class="icon-crosshairs"></i>
                    </div>
                </div>
                <div class="la-kpi__value">{{ $totals['unique_uris'] ?? 0 }} <span class="fs-6 text-muted fw-normal">/ {{ $totals['unique_modules'] ?? 0 }}</span></div>
                <div class="la-kpi__meta la-tabular">
                    {{ $dossier['last_seen'] ? $dossier['last_seen']->format('Y-m-d H:i') : '—' }}
                </div>
            </div>
        </div>
    </div>

    {{-- Analytics Row: Attack Vectors & Attacker Profile --}}
    <div class="row g-3">
        <div class="col-lg-6">
            <div class="card h-100">
                <div class="card-header d-flex align-items-center justify-content-between">
                    <h6 class="mb-0 fw-semibold">{{ trans('lavero-admin-wafu::wafu.attack_vectors') }}</h6>
                    <span class="la-badge la-badge--neutral la-tabular">{{ count($vectors) }}</span>
                </div>
                <div class="card-body">
                    @if(empty($vectors))
                        <div class="la-empty py-3">
                            <div class="la-empty__icon"><i class="icon-shield-alt"></i></div>
                            <div class="la-empty__title">{{ trans('lavero-admin-wafu::wafu.no_events_for_block') }}</div>
                        </div>
                    @else
                        <div class="d-flex flex-column gap-3">
                            @foreach($vectors as $vec)
                                <div>
                                    <div class="d-flex justify-content-between align-items-center mb-1 small">
                                        <span class="fw-medium">
                                            {{ $moduleLabels[$vec['module']] ?? $vec['module'] }}
                                            <code class="la-code ms-1">{{ $vec['module'] }}</code>
                                        </span>
                                        <span class="la-tabular text-muted">{{ $vec['count'] }} ({{ $vec['percent'] }}%)</span>
                                    </div>
                                    <div class="progress wafu-progress">
                                        <div class="progress-bar bg-{{ $vec['weight'] >= 28 ? 'danger' : ($vec['weight'] >= 18 ? 'warning' : 'info') }}"
                                             role="progressbar"
                                             style="width: {{ max(3, $vec['percent']) }}%"
                                             aria-valuenow="{{ $vec['percent'] }}"
                                             aria-valuemin="0"
                                             aria-valuemax="100"></div>
                                    </div>
                                </div>
                            @endforeach
                        </div>

                        @if(!empty($activityBuckets))
                            <hr class="my-3">
                            <div class="text-muted small mb-2">{{ trans('lavero-admin-wafu::wafu.activity_trend') }}</div>
                            <div class="wafu-timeline" role="img" aria-label="{{ trans('lavero-admin-wafu::wafu.activity_trend') }}">
                                @foreach($activityBuckets as $bucket)
                                    @php $barHeight = $bucket['count'] > 0 ? max(10, (float) $bucket['percent']) : 2; @endphp
                                    <div class="wafu-timeline__col" title="{{ $bucket['label'] }}: {{ $bucket['count'] }}">
                                        <div class="wafu-timeline__track">
                                            <div class="wafu-timeline__bar {{ $bucket['count'] > 0 ? 'has-value' : '' }}" style="height: {{ $barHeight }}%"></div>
                                        </div>
                                        <span class="wafu-timeline__label la-tabular">{{ $bucket['label'] }}</span>
                                    </div>
                                @endforeach
                            </div>
                        @endif

                        @if(!empty($topReasons))
                            <hr class="my-3">
                            <div class="text-muted small mb-2">{{ trans('lavero-admin-wafu::wafu.top_reasons') }}</div>
                            <div class="d-flex flex-column gap-1 small">
                                @foreach($topReasons as $reasonText => $reasonCount)
                                    <div class="d-flex align-items-center justify-content-between gap-2">
                                        <span class="text-break">{{ \Illuminate\Support\Str::limit((string) $reasonText, 85) }}</span>
                                        <span class="la-badge la-badge--neutral la-tabular flex-shrink-0">&times;{{ $reasonCount }}</span>
                                    </div>
                                @endforeach
                            </div>
                        @endif

                        @if(!empty($methods) || !empty($statuses))
                            <hr class="my-3">
                            <div class="d-flex flex-wrap gap-3 small">
                                @if(!empty($methods))
                                    <div>
                                        <span class="text-muted me-1">{{ trans('lavero-admin-wafu::wafu.method') }}:</span>
                                        @foreach($methods as $method => $cnt)
                                            <span class="la-badge la-badge--{{ $methodColors[strtoupper((string) $method)] ?? 'neutral' }} me-1">{{ $method }}: {{ $cnt }}</span>
                                        @endforeach
                                    </div>
                                @endif
                                @if(!empty($statuses))
                                    <div>
                                        <span class="text-muted me-1">{{ trans('lavero-admin-wafu::wafu.status_code') }}:</span>
                                        @foreach($statuses as $code => $cnt)
                                            <span class="la-badge la-badge--{{ $code >= 400 ? 'danger' : 'neutral' }} me-1">{{ $code }}: {{ $cnt }}</span>
                                        @endforeach
                                    </div>
                                @endif
                            </div>
                        @endif
                    @endif
                </div>
            </div>
        </div>

        <div class="col-lg-6">
            <div class="card h-100">
                <div class="card-header d-flex align-items-center justify-content-between">
                    <h6 class="mb-0 fw-semibold">{{ trans('lavero-admin-wafu::wafu.attacker_profile') }}</h6>
                    @if($subnet)
                        <span class="la-badge la-badge--neutral">{{ trans('lavero-admin-wafu::wafu.subnet') }}: {{ $subnet }}</span>
                    @endif
                </div>
                <div class="card-body d-flex flex-column gap-3">
                    <div class="row g-2 small">
                        <div class="col-6">
                            <div class="text-muted">{{ trans('lavero-admin-wafu::wafu.first_seen') }}</div>
                            <div class="fw-medium la-tabular">{{ $dossier['first_seen'] ? $dossier['first_seen']->format('Y-m-d H:i:s') : '—' }}</div>
                        </div>
                        <div class="col-6">
                            <div class="text-muted">{{ trans('lavero-admin-wafu::wafu.last_seen') }}</div>
                            <div class="fw-medium la-tabular">{{ $dossier['last_seen'] ? $dossier['last_seen']->format('Y-m-d H:i:s') : '—' }}</div>
                        </div>
                        <div class="col-6">
                            <div class="text-muted">{{ trans('lavero-admin-wafu::wafu.active_span') }}</div>
                            <div class="fw-medium la-tabular">{{ $activeSpan }}</div>
                        </div>
                        <div class="col-6">
                            <div class="text-muted">{{ trans('lavero-admin-wafu::wafu.network_info') }}</div>
                            <div class="fw-medium">{{ $network['ip_version'] }} &middot; {{ trans('lavero-admin-wafu::wafu.ip_scope_' . $network['scope']) }}</div>
                        </div>
                    </div>

                    @if(!empty($risk['factors']))
                        <div>
                            <div class="text-muted small mb-2">{{ trans('lavero-admin-wafu::wafu.risk_factors') }}</div>
                            <div class="d-flex flex-wrap gap-2">
                                @foreach($risk['factors'] as $factor)
                                    <span class="la-badge la-badge--{{ $factor['points'] >= 20 ? 'danger' : ($factor['points'] >= 12 ? 'warning' : 'info') }}">
                                        {{ trans('lavero-admin-wafu::wafu.risk_factor_' . $factor['key']) }}
                                        (+{{ $factor['points'] }})
                                    </span>
                                @endforeach
                            </div>
                        </div>
                    @endif

                    <div>
                        <div class="text-muted small mb-2">{{ trans('lavero-admin-wafu::wafu.detected_user_agents') }}</div>
                        @if(empty($userAgents))
                            <div class="text-muted small">—</div>
                        @else
                            <div class="d-flex flex-column gap-2">
                                @foreach($userAgents as $ua)
                                    @php
                                        $cls = $ua['classification'];
                                        $blockToken = $ua['block_token'] ?? null;
                                    @endphp
                                    <div class="d-flex align-items-start justify-content-between gap-2 p-2 rounded wafu-subtle-box">
                                        <div class="small text-break font-monospace">{{ $ua['value'] }}</div>
                                        <div class="d-flex align-items-center gap-1 flex-shrink-0">
                                            <span class="la-badge la-badge--{{ $cls['badge'] === 'secondary' ? 'neutral' : $cls['badge'] }}">{{ trans('lavero-admin-wafu::wafu.' . $cls['label_key']) }}</span>
                                            <span class="la-tabular small text-muted">&times;{{ $ua['count'] }}</span>
                                            @if(!empty($blockToken))
                                                <form action="{{ route('wafu.center.rules.store') }}" method="POST" class="d-inline ms-1">
                                                    @csrf
                                                    <input type="hidden" name="module" value="bad_bots">
                                                    <input type="hidden" name="match_type" value="contains">
                                                    <input type="hidden" name="value" value="{{ $blockToken }}">
                                                    <button type="submit" class="la-row-btn" style="width: 28px; height: 28px;" title="{{ trans('lavero-admin-wafu::wafu.block_ua_marker') }}: {{ $blockToken }}" aria-label="{{ trans('lavero-admin-wafu::wafu.block_ua_marker') }}">
                                                        <i class="icon-ban"></i>
                                                    </button>
                                                </form>
                                            @endif
                                        </div>
                                    </div>
                                @endforeach
                            </div>
                        @endif
                    </div>
                </div>
            </div>
        </div>
    </div>

    {{-- Contextual Suggestions --}}
    @if(!empty($suggestions))
        <div class="card">
            <div class="card-header d-flex align-items-center justify-content-between">
                <h6 class="mb-0 fw-semibold">
                    <i class="icon-bolt me-1"></i>{{ trans('lavero-admin-wafu::wafu.recommended_defenses') }}
                </h6>
                <a href="{{ admin_url('wafu/center') }}" class="small text-decoration-none">{{ trans('lavero-admin-wafu::wafu.open_security_center') }}</a>
            </div>
            <div class="card-body d-flex flex-column gap-2">
                @foreach($suggestions as $sug)
                    <div class="d-flex flex-wrap align-items-center justify-content-between gap-3 p-3 rounded wafu-subtle-box">
                        <div class="d-flex flex-column gap-1">
                            <div class="d-flex align-items-center gap-2 flex-wrap">
                                <span class="la-badge la-badge--{{ $sug['severity'] === 'critical' ? 'danger' : ($sug['severity'] === 'high' ? 'warning' : 'info') }}">
                                    {{ trans('lavero-admin-wafu::wafu.severity_' . $sug['severity']) }}
                                </span>
                                <span class="fw-semibold">{{ $sug['title'] }}</span>
                                <code class="la-code">{{ $sug['value'] }}</code>
                            </div>
                            <div class="text-muted small">{{ $sug['rationale'] }}</div>
                        </div>
                        <div>
                            @if($sug['type'] === 'cidr_block')
                                <form action="{{ route('wafu.center.subnet.block') }}" method="POST" class="d-inline">
                                    @csrf
                                    <input type="hidden" name="subnet" value="{{ $sug['value'] }}">
                                    <input type="hidden" name="reason" value="{{ $sug['title'] }}">
                                    <button type="submit" class="btn btn-sm btn-soft-danger">
                                        <i class="icon-ban me-1"></i>{{ trans('lavero-admin-wafu::wafu.block_subnet') }}
                                    </button>
                                </form>
                            @else
                                <form action="{{ route('wafu.center.rules.store') }}" method="POST" class="d-inline">
                                    @csrf
                                    <input type="hidden" name="module" value="{{ $sug['module'] }}">
                                    <input type="hidden" name="match_type" value="{{ $sug['type'] === 'uri_deny_prefix' ? 'prefix' : 'regex' }}">
                                    <input type="hidden" name="value" value="{{ $sug['value'] }}">
                                    <input type="hidden" name="title" value="{{ $sug['title'] }}">
                                    <button type="submit" class="btn btn-sm btn-soft-primary">
                                        <i class="icon-plus me-1"></i>{{ trans('lavero-admin-wafu::wafu.apply_rule') }}
                                    </button>
                                </form>
                            @endif
                        </div>
                    </div>
                @endforeach
            </div>
        </div>
    @endif

    {{-- Top Targeted URIs & Subnet Neighbors --}}
    <div class="row g-3">
        <div class="col-lg-6">
            <div class="card h-100">
                <div class="card-header">
                    <h6 class="mb-0 fw-semibold">{{ trans('lavero-admin-wafu::wafu.top_targeted_uris') }}</h6>
                </div>
                <div class="card-body p-0">
                    @if(empty($topUris))
                        <div class="la-empty py-3">
                            <div class="la-empty__icon"><i class="icon-link"></i></div>
                            <div class="la-empty__title">{{ trans('lavero-admin-wafu::wafu.no_data') }}</div>
                        </div>
                    @else
                        <div class="table-responsive">
                            <table class="table table-hover align-middle mb-0">
                                <thead>
                                    <tr>
                                        <th class="ps-3">{{ trans('lavero-admin-wafu::wafu.uri') }}</th>
                                        <th class="text-end">{{ trans('lavero-admin-wafu::wafu.hits') }}</th>
                                        <th class="text-end pe-3">{{ trans('lavero-admin-wafu::wafu.action') }}</th>
                                    </tr>
                                </thead>
                                <tbody>
                                    @foreach($topUris as $item)
                                        <tr>
                                            <td class="ps-3 text-break"><code class="la-code">{{ $item['uri'] }}</code></td>
                                            <td class="text-end la-tabular text-nowrap">{{ $item['count'] }} <span class="text-muted small">({{ $item['percent'] }}%)</span></td>
                                            <td class="text-end pe-3">
                                                @if($item['uri'] !== '/')
                                                    <form action="{{ route('wafu.center.rules.store') }}" method="POST" class="d-inline">
                                                        @csrf
                                                        <input type="hidden" name="module" value="uri_rules">
                                                        <input type="hidden" name="match_type" value="prefix">
                                                        <input type="hidden" name="value" value="{{ $item['uri'] }}">
                                                        <button type="submit" class="la-row-btn" title="{{ trans('lavero-admin-wafu::wafu.deny_uri_prefix') }}" aria-label="{{ trans('lavero-admin-wafu::wafu.deny_uri_prefix') }}">
                                                            <i class="icon-ban"></i>
                                                        </button>
                                                    </form>
                                                @endif
                                            </td>
                                        </tr>
                                    @endforeach
                                </tbody>
                            </table>
                        </div>
                    @endif
                </div>
            </div>
        </div>

        <div class="col-lg-6">
            <div class="card h-100">
                <div class="card-header d-flex flex-wrap align-items-center justify-content-between gap-2">
                    <h6 class="mb-0 fw-semibold">{{ trans('lavero-admin-wafu::wafu.subnet_neighbors') }}</h6>
                    @if(!$dossier['is_cidr'] && $subnet && $dossier['subnet_is_public'])
                        <form action="{{ route('wafu.center.subnet.block') }}" method="POST" class="d-inline">
                            @csrf
                            <input type="hidden" name="subnet" value="{{ $subnet }}">
                            <input type="hidden" name="reason" value="Subnet escalated from block #{{ $block->id }}">
                            <button type="submit" class="btn btn-sm btn-soft-danger">
                                <i class="icon-ban me-1"></i>{{ trans('lavero-admin-wafu::wafu.block_subnet') }} {{ $subnet }}
                            </button>
                        </form>
                    @endif
                </div>
                <div class="card-body p-0">
                    @if(empty($neighbors))
                        <div class="la-empty py-3">
                            <div class="la-empty__icon"><i class="icon-network-wired"></i></div>
                            <div class="la-empty__title">{{ trans('lavero-admin-wafu::wafu.no_subnet_neighbors') }}</div>
                        </div>
                    @else
                        <div class="table-responsive">
                            <table class="table table-hover align-middle mb-0">
                                <thead>
                                    <tr>
                                        <th class="ps-3">{{ trans('lavero-admin-wafu::wafu.ip') }}</th>
                                        <th>{{ trans('lavero-admin-wafu::wafu.block_status') }}</th>
                                        <th class="text-end">{{ trans('lavero-admin-wafu::wafu.hits') }}</th>
                                        <th class="text-end pe-3">{{ trans('lavero-admin-wafu::wafu.action') }}</th>
                                    </tr>
                                </thead>
                                <tbody>
                                    @foreach($neighbors as $neighbor)
                                        <tr>
                                            <td class="ps-3">
                                                @if(!empty($neighbor['block_id']))
                                                    <a href="{{ admin_url('wafu/blocks/' . $neighbor['block_id']) }}" class="text-decoration-none"><code class="la-code">{{ $neighbor['ip'] }}</code></a>
                                                @else
                                                    <code class="la-code">{{ $neighbor['ip'] }}</code>
                                                @endif
                                            </td>
                                            <td>
                                                @if($neighbor['is_blocked'])
                                                    <span class="la-badge la-badge--danger">{{ trans('lavero-admin-wafu::wafu.blocked') }}</span>
                                                @else
                                                    <span class="la-badge la-badge--neutral">{{ trans('lavero-admin-wafu::wafu.active') }}</span>
                                                @endif
                                            </td>
                                            <td class="text-end la-tabular">{{ $neighbor['events_count'] }}</td>
                                            <td class="text-end pe-3">
                                                @if(!empty($neighbor['block_id']))
                                                    <a href="{{ admin_url('wafu/blocks/' . $neighbor['block_id']) }}" class="btn btn-sm btn-outline-primary">{{ trans('lavero-admin-wafu::wafu.open_dossier') }}</a>
                                                @else
                                                    <form action="{{ route('wafu.ip.toggle') }}" method="POST" class="d-inline">
                                                        @csrf
                                                        <input type="hidden" name="ip" value="{{ $neighbor['ip'] }}">
                                                        <input type="hidden" name="reason" value="Subnet neighbor of {{ $blockIp }}">
                                                        <button type="submit" class="btn btn-sm btn-soft-danger">{{ trans('lavero-admin-wafu::wafu.block') }}</button>
                                                    </form>
                                                @endif
                                            </td>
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

    {{-- Interactive Forensic Timeline Card --}}
    <div class="card">
        <div class="d-flex flex-wrap align-items-center justify-content-between border-bottom pe-3">
            <div class="la-tabs border-bottom-0" role="tablist">
                <button type="button" class="la-tab is-active" data-wafu-tab="events" role="tab">
                    {{ trans('lavero-admin-wafu::wafu.events') }}
                    <span class="la-badge la-badge--neutral la-tabular">{{ $events->count() }}</span>
                </button>
                <button type="button" class="la-tab" data-wafu-tab="journal" role="tab">
                    {{ trans('lavero-admin-wafu::wafu.journal_title') }}
                    <span class="la-badge la-badge--neutral la-tabular">{{ $journals->count() }}</span>
                </button>
                <button type="button" class="la-tab" data-wafu-tab="evidence" role="tab">
                    {{ trans('lavero-admin-wafu::wafu.tab_evidence') }}
                    <span class="la-badge la-badge--neutral la-tabular">{{ count($evidenceSamples) }}</span>
                </button>
            </div>

            @if(!$dossier['is_cidr'])
                <div class="d-flex flex-wrap align-items-center gap-2 py-2 ps-3 small">
                    <a href="{{ admin_url('wafu/events?ip=' . urlencode($blockIp)) }}" class="text-decoration-none">
                        {{ trans('lavero-admin-wafu::wafu.open_all_events') }} <i class="icon-external-link-alt ms-1"></i>
                    </a>
                    <span class="text-muted">&middot;</span>
                    <a href="{{ admin_url('wafu/journal?ip=' . urlencode($blockIp)) }}" class="text-decoration-none">
                        {{ trans('lavero-admin-wafu::wafu.open_all_journal') }} <i class="icon-external-link-alt ms-1"></i>
                    </a>
                </div>
            @endif
        </div>

        <div class="card-body p-0">
            {{-- Panel: Events --}}
            <div data-wafu-panel="events">
                @if($events->isEmpty())
                    <div class="la-empty py-3">
                        <div class="la-empty__icon"><i class="icon-list"></i></div>
                        <div class="la-empty__title">{{ trans('lavero-admin-wafu::wafu.no_events_for_block') }}</div>
                    </div>
                @else
                    <div class="d-flex flex-wrap align-items-center justify-content-between gap-2 px-3 py-2 border-bottom">
                        <div class="la-segmented" role="group">
                            <button type="button" class="la-segmented__item is-active" data-event-module="all">{{ trans('lavero-admin-wafu::wafu.status_all') }}</button>
                            @foreach($vectors as $vec)
                                <button type="button" class="la-segmented__item" data-event-module="{{ $vec['module'] }}">
                                    {{ $moduleLabels[$vec['module']] ?? $vec['module'] }}
                                </button>
                            @endforeach
                        </div>
                        <div class="d-flex align-items-center gap-2">
                            @if($eventsTotal > $events->count())
                                <span class="small text-muted la-tabular text-nowrap">{{ trans('lavero-admin-wafu::wafu.showing_latest_of', ['shown' => $events->count(), 'total' => $eventsTotal]) }}</span>
                            @endif
                            <input type="search" class="form-control form-control-sm" data-events-search style="min-width: 210px;" placeholder="{{ trans('lavero-admin-wafu::wafu.filter_events_placeholder') }}">
                        </div>
                    </div>
                    <div class="table-responsive">
                        <table class="table table-hover align-middle mb-0" data-events-table>
                            <thead>
                                <tr>
                                    <th class="ps-3">{{ trans('lavero-admin-wafu::wafu.time') }}</th>
                                    <th>{{ trans('lavero-admin-wafu::wafu.ip') }}</th>
                                    <th>{{ trans('lavero-admin-wafu::wafu.method') }}</th>
                                    <th>{{ trans('lavero-admin-wafu::wafu.uri') }}</th>
                                    <th>{{ trans('lavero-admin-wafu::wafu.module') }}</th>
                                    <th>{{ trans('lavero-admin-wafu::wafu.reason') }}</th>
                                    <th class="text-end pe-3">{{ trans('lavero-admin-wafu::wafu.action') }}</th>
                                </tr>
                            </thead>
                            <tbody>
                                @foreach($events as $event)
                                    @php
                                        $eMod = (string) $event->module;
                                        $eMethod = strtoupper((string) $event->method);
                                    @endphp
                                    <tr data-row-module="{{ $eMod }}" data-row-search="{{ mb_strtolower($event->ip . ' ' . $event->method . ' ' . $event->uri . ' ' . $eMod . ' ' . $event->reason) }}">
                                        <td class="ps-3 la-tabular small text-nowrap">{{ $event->created_at ? $event->created_at->format('Y-m-d H:i:s') : '' }}</td>
                                        <td><code class="la-code">{{ $event->ip }}</code></td>
                                        <td><span class="la-badge la-badge--{{ $methodColors[$eMethod] ?? 'neutral' }}">{{ $eMethod }}</span></td>
                                        <td class="text-break small" title="{{ $event->uri }}">{{ \Illuminate\Support\Str::limit((string) $event->uri, 55) }}</td>
                                        <td><span class="la-badge la-badge--{{ $moduleColors[$eMod] ?? 'primary-soft' }}">{{ $moduleLabels[$eMod] ?? $eMod }}</span></td>
                                        <td class="small">{{ \Illuminate\Support\Str::limit((string) $event->reason, 50) }}</td>
                                        <td class="text-end pe-3">
                                            <a href="{{ admin_url('wafu/events/' . $event->id) }}" class="btn btn-sm btn-outline-primary">
                                                {{ trans('admin.show') }}
                                            </a>
                                        </td>
                                    </tr>
                                @endforeach
                            </tbody>
                        </table>
                    </div>
                @endif
            </div>

            {{-- Panel: Journal --}}
            <div data-wafu-panel="journal" class="d-none">
                @if($journals->isEmpty())
                    <div class="la-empty py-3">
                        <div class="la-empty__icon"><i class="icon-book"></i></div>
                        <div class="la-empty__title">{{ trans('lavero-admin-wafu::wafu.no_journal_for_block') }}</div>
                    </div>
                @else
                    <div class="d-flex flex-wrap align-items-center justify-content-between gap-2 px-3 py-2 border-bottom">
                        <div class="la-segmented" role="group">
                            <button type="button" class="la-segmented__item is-active" data-journal-decision="all">{{ trans('lavero-admin-wafu::wafu.status_all') }}</button>
                            <button type="button" class="la-segmented__item" data-journal-decision="block">block</button>
                            <button type="button" class="la-segmented__item" data-journal-decision="match">match</button>
                            <button type="button" class="la-segmented__item" data-journal-decision="allow">allow</button>
                        </div>
                        <div class="d-flex align-items-center gap-2">
                            @if($journalsTotal > $journals->count())
                                <span class="small text-muted la-tabular text-nowrap">{{ trans('lavero-admin-wafu::wafu.showing_latest_of', ['shown' => $journals->count(), 'total' => $journalsTotal]) }}</span>
                            @endif
                            <input type="search" class="form-control form-control-sm" data-journal-search style="min-width: 210px;" placeholder="{{ trans('lavero-admin-wafu::wafu.filter_journal_placeholder') }}">
                        </div>
                    </div>
                    <div class="table-responsive">
                        <table class="table table-hover align-middle mb-0" data-journal-table>
                            <thead>
                                <tr>
                                    <th class="ps-3">{{ trans('lavero-admin-wafu::wafu.time') }}</th>
                                    <th>{{ trans('lavero-admin-wafu::wafu.ip') }}</th>
                                    <th>{{ trans('lavero-admin-wafu::wafu.method') }}</th>
                                    <th>{{ trans('lavero-admin-wafu::wafu.uri') }}</th>
                                    <th>{{ trans('lavero-admin-wafu::wafu.journal_watch') }}</th>
                                    <th>{{ trans('lavero-admin-wafu::wafu.journal_decision') }}</th>
                                    <th class="text-end pe-3">{{ trans('lavero-admin-wafu::wafu.action') }}</th>
                                </tr>
                            </thead>
                            <tbody>
                                @foreach($journals as $entry)
                                    @php $jMethod = strtoupper((string) $entry->method); @endphp
                                    <tr data-row-decision="{{ $entry->decision }}" data-row-search="{{ mb_strtolower($entry->ip . ' ' . $entry->method . ' ' . $entry->uri . ' ' . $entry->watch . ' ' . $entry->decision . ' ' . $entry->reason) }}">
                                        <td class="ps-3 la-tabular small text-nowrap">{{ $entry->created_at ? $entry->created_at->format('Y-m-d H:i:s') : '' }}</td>
                                        <td><code class="la-code">{{ $entry->ip }}</code></td>
                                        <td><span class="la-badge la-badge--{{ $methodColors[$jMethod] ?? 'neutral' }}">{{ $jMethod }}</span></td>
                                        <td class="text-break small" title="{{ $entry->uri }}">{{ \Illuminate\Support\Str::limit((string) $entry->uri, 55) }}</td>
                                        <td><span class="la-badge la-badge--{{ $entry->watch === 'trigger' ? 'warning' : 'neutral' }}">{{ $entry->watch }}</span></td>
                                        <td><span class="la-badge la-badge--{{ $entry->decision === 'block' ? 'danger' : ($entry->decision === 'match' ? 'warning' : 'success') }}">{{ $entry->decision }}</span></td>
                                        <td class="text-end pe-3">
                                            <a href="{{ admin_url('wafu/journal/' . $entry->id) }}" class="btn btn-sm btn-outline-primary">
                                                {{ trans('admin.show') }}
                                            </a>
                                        </td>
                                    </tr>
                                @endforeach
                            </tbody>
                        </table>
                    </div>
                @endif
            </div>

            {{-- Panel: Evidence & Payloads --}}
            <div data-wafu-panel="evidence" class="d-none p-3">
                @if(empty($evidenceSamples))
                    <div class="la-empty py-3">
                        <div class="la-empty__icon"><i class="icon-code"></i></div>
                        <div class="la-empty__title">{{ trans('lavero-admin-wafu::wafu.no_evidence_for_block') }}</div>
                    </div>
                @else
                    <div class="d-flex flex-column gap-3">
                        @foreach($evidenceSamples as $sample)
                            @php
                                $sMod = (string) ($sample['module'] ?? '');
                                $sMethod = strtoupper((string) ($sample['method'] ?? 'GET'));
                            @endphp
                            <div class="p-3 rounded wafu-subtle-box">
                                <div class="d-flex flex-wrap align-items-center justify-content-between gap-2 mb-2">
                                    <div class="d-flex flex-wrap align-items-center gap-2 small">
                                        <span class="la-badge la-badge--{{ $moduleColors[$sMod] ?? 'primary-soft' }}">{{ $moduleLabels[$sMod] ?? $sMod }}</span>
                                        <span class="la-badge la-badge--{{ $methodColors[$sMethod] ?? 'neutral' }}">{{ $sMethod }}</span>
                                        <code class="la-code text-break">{{ \Illuminate\Support\Str::limit((string) $sample['uri'], 90) }}</code>
                                        <span class="text-muted la-tabular">{{ $sample['time'] }}</span>
                                    </div>
                                    <div class="d-flex align-items-center gap-2">
                                        @if(!empty($sample['payload_json']))
                                            <button type="button" class="btn btn-sm btn-outline-secondary wafu-copy-btn" data-copy="{{ $sample['payload_json'] }}">
                                                <i class="icon-copy me-1"></i>{{ trans('lavero-admin-wafu::wafu.copy_payload') }}
                                            </button>
                                        @endif
                                        <a href="{{ admin_url('wafu/events/' . $sample['id']) }}" class="btn btn-sm btn-outline-primary">
                                            {{ trans('admin.show') }}
                                        </a>
                                    </div>
                                </div>

                                @if(!empty($sample['reason']))
                                    <div class="small mb-2"><strong>{{ trans('lavero-admin-wafu::wafu.reason') }}:</strong> {{ $sample['reason'] }}</div>
                                @endif

                                @if(!empty($sample['matched_rule']))
                                    <div class="small mb-2">
                                        <strong>{{ trans('lavero-admin-wafu::wafu.matched_signature') }}:</strong>
                                        <code class="la-code text-break ms-1">{{ $sample['matched_rule'] }}</code>
                                    </div>
                                @endif

                                @if(!empty($sample['payload_json']))
                                    <pre class="la-code-block mb-0">{{ $sample['payload_json'] }}</pre>
                                @endif
                            </div>
                        @endforeach
                    </div>
                @endif
            </div>
        </div>
    </div>

    <script type="application/json" id="wafu-dossier-export">{!! $exportJson !!}</script>
</div>

<style>
.wafu-dossier .wafu-progress {
    height: 8px;
    background-color: var(--la-surface-subtle);
    border-radius: var(--la-radius-pill);
}
.wafu-dossier .wafu-progress--thin {
    height: 5px;
}
.wafu-dossier .wafu-subtle-box {
    background-color: var(--la-surface-subtle);
    border: 1px solid var(--la-border);
}
.wafu-dossier .wafu-timeline {
    display: flex;
    align-items: flex-end;
    gap: 4px;
    height: 76px;
    overflow-x: auto;
    padding-bottom: 2px;
}
.wafu-dossier .wafu-timeline__col {
    flex: 1 1 0;
    min-width: 22px;
    height: 100%;
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 3px;
}
.wafu-dossier .wafu-timeline__track {
    flex: 1 1 auto;
    width: 100%;
    display: flex;
    align-items: flex-end;
    justify-content: center;
}
.wafu-dossier .wafu-timeline__bar {
    width: 100%;
    max-width: 22px;
    background: var(--la-border);
    border-radius: 3px 3px 1px 1px;
}
.wafu-dossier .wafu-timeline__bar.has-value {
    background: var(--la-primary-active);
}
.wafu-dossier .wafu-timeline__label {
    font-size: 0.65rem;
    color: var(--la-text-muted);
    white-space: nowrap;
}
@media (max-width: 767.98px) {
    .wafu-dossier .card-body {
        padding: var(--la-space-3);
    }
}
</style>

<script>
(function () {
    function flashBtn(btn, label) {
        var orig = btn.innerHTML;
        btn.innerHTML = '<i class="icon-check me-1"></i>' + label;
        setTimeout(function () { btn.innerHTML = orig; }, 1200);
    }

    function copyText(text, btn, copiedLabel) {
        if (!text || !navigator.clipboard || !navigator.clipboard.writeText) {
            return;
        }
        navigator.clipboard.writeText(text).then(function () {
            flashBtn(btn, copiedLabel);
        });
    }

    function buildMarkdownReport(data) {
        if (!data) return '';
        var lines = [
            '# WAFU Block Dossier: ' + (data.target || ''),
            '',
            '- Status: ' + (data.is_blocked ? 'BLOCKED' : 'UNBLOCKED'),
            '- Verdict: ' + (data.verdict || ''),
            '- Risk Score: ' + ((data.risk && data.risk.score) || 0) + '/100 (' + ((data.risk && data.risk.level) || '') + ')',
            '- Reason: ' + (data.reason || '—'),
            '- Blocked At: ' + (data.blocked_at || '—'),
            '- Network: ' + ((data.network && data.network.ip_version) || '') + ' / ' + ((data.network && data.network.scope) || '') + ((data.network && data.network.subnet) ? (' / ' + data.network.subnet) : ''),
            '- Totals: ' + ((data.totals && data.totals.events) || 0) + ' events, ' + ((data.totals && data.totals.journals) || 0) + ' journal entries, peak 5m burst: ' + ((data.totals && data.totals.peak_burst_5m) || 0),
        ];

        if (Array.isArray(data.vectors) && data.vectors.length) {
            lines.push('', '## Attack Vectors');
            data.vectors.forEach(function (v) {
                lines.push('- ' + v.module + ': ' + v.count + ' (' + v.percent + '%)');
            });
        }
        if (Array.isArray(data.top_uris) && data.top_uris.length) {
            lines.push('', '## Top Targeted URIs');
            data.top_uris.forEach(function (u) {
                lines.push('- `' + u.uri + '`: ' + u.count);
            });
        }
        if (Array.isArray(data.user_agents) && data.user_agents.length) {
            lines.push('', '## User-Agents');
            data.user_agents.forEach(function (ua) {
                lines.push('- [' + ua.type + '] `' + ua.value + '` (x' + ua.count + ')');
            });
        }
        return lines.join('\n');
    }

    function initWafuDossier() {
        document.querySelectorAll('.wafu-dossier[data-wafu-dossier-initialized="0"]').forEach(function (root) {
            root.setAttribute('data-wafu-dossier-initialized', '1');
            var copiedLabel = root.getAttribute('data-copied-text') || 'Copied!';
            var blockTarget = (root.getAttribute('data-block-target') || 'block').replace(/[^A-Za-z0-9._-]+/g, '_');

            var exportNode = root.querySelector('#wafu-dossier-export');
            var exportData = null;
            if (exportNode) {
                try {
                    exportData = JSON.parse(exportNode.textContent);
                } catch (e) {
                    exportData = null;
                }
            }

            // Tabs
            root.querySelectorAll('[data-wafu-tab]').forEach(function (btn) {
                btn.addEventListener('click', function () {
                    var target = btn.getAttribute('data-wafu-tab');
                    root.querySelectorAll('[data-wafu-tab]').forEach(function (b) {
                        b.classList.toggle('is-active', b === btn);
                    });
                    root.querySelectorAll('[data-wafu-panel]').forEach(function (panel) {
                        panel.classList.toggle('d-none', panel.getAttribute('data-wafu-panel') !== target);
                    });
                });
            });

            // Copy buttons
            root.querySelectorAll('.wafu-copy-btn').forEach(function (btn) {
                btn.addEventListener('click', function () {
                    copyText(btn.getAttribute('data-copy') || '', btn, copiedLabel);
                });
            });

            // Copy Markdown IOC Report
            var copyReportBtn = root.querySelector('#wafu-copy-report-btn');
            if (copyReportBtn && exportData) {
                copyReportBtn.addEventListener('click', function () {
                    copyText(buildMarkdownReport(exportData), copyReportBtn, copiedLabel);
                });
            }

            // Download JSON Report
            var exportJsonBtn = root.querySelector('#wafu-export-json-btn');
            if (exportJsonBtn && exportData) {
                exportJsonBtn.addEventListener('click', function () {
                    var blob = new Blob([JSON.stringify(exportData, null, 2)], { type: 'application/json;charset=utf-8' });
                    var url = URL.createObjectURL(blob);
                    var a = document.createElement('a');
                    a.href = url;
                    a.download = 'wafu-dossier-' + blockTarget + '.json';
                    document.body.appendChild(a);
                    a.click();
                    document.body.removeChild(a);
                    setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
                });
            }

            // Inline reason edit
            var reasonDisplay = root.querySelector('#wafu-reason-display');
            var reasonForm = root.querySelector('#wafu-reason-edit-form');
            var reasonEditBtn = root.querySelector('#wafu-reason-edit-btn');
            var reasonCancelBtn = root.querySelector('#wafu-reason-cancel-btn');
            if (reasonEditBtn && reasonForm && reasonDisplay) {
                reasonEditBtn.addEventListener('click', function () {
                    reasonDisplay.classList.add('d-none');
                    reasonForm.classList.remove('d-none');
                    var inp = reasonForm.querySelector('input[name="reason"]');
                    if (inp) { inp.focus(); inp.select(); }
                });
            }
            if (reasonCancelBtn && reasonForm && reasonDisplay) {
                reasonCancelBtn.addEventListener('click', function () {
                    reasonForm.classList.add('d-none');
                    reasonDisplay.classList.remove('d-none');
                });
            }

            // Events table filter
            var activeMod = 'all';
            var evSearch = root.querySelector('[data-events-search]');
            function filterEvents() {
                var q = evSearch ? evSearch.value.toLowerCase().trim() : '';
                root.querySelectorAll('[data-events-table] tbody tr').forEach(function (tr) {
                    var mod = tr.getAttribute('data-row-module') || '';
                    var hay = tr.getAttribute('data-row-search') || '';
                    var ok = (activeMod === 'all' || mod === activeMod) && (q === '' || hay.indexOf(q) !== -1);
                    tr.classList.toggle('d-none', !ok);
                });
            }
            root.querySelectorAll('[data-event-module]').forEach(function (btn) {
                btn.addEventListener('click', function () {
                    activeMod = btn.getAttribute('data-event-module') || 'all';
                    root.querySelectorAll('[data-event-module]').forEach(function (b) {
                        b.classList.toggle('is-active', b === btn);
                    });
                    filterEvents();
                });
            });
            if (evSearch) {
                evSearch.addEventListener('input', filterEvents);
            }

            // Journal table filter
            var activeDec = 'all';
            var jSearch = root.querySelector('[data-journal-search]');
            function filterJournal() {
                var q = jSearch ? jSearch.value.toLowerCase().trim() : '';
                root.querySelectorAll('[data-journal-table] tbody tr').forEach(function (tr) {
                    var dec = tr.getAttribute('data-row-decision') || '';
                    var hay = tr.getAttribute('data-row-search') || '';
                    var ok = (activeDec === 'all' || dec === activeDec) && (q === '' || hay.indexOf(q) !== -1);
                    tr.classList.toggle('d-none', !ok);
                });
            }
            root.querySelectorAll('[data-journal-decision]').forEach(function (btn) {
                btn.addEventListener('click', function () {
                    activeDec = btn.getAttribute('data-journal-decision') || 'all';
                    root.querySelectorAll('[data-journal-decision]').forEach(function (b) {
                        b.classList.toggle('is-active', b === btn);
                    });
                    filterJournal();
                });
            });
            if (jSearch) {
                jSearch.addEventListener('input', filterJournal);
            }
        });
    }

    initWafuDossier();
    if (!window.__wafuDossierPjaxBound) {
        window.__wafuDossierPjaxBound = true;
        document.addEventListener('pjax:complete', initWafuDossier);
        document.addEventListener('pjax:end', initWafuDossier);
    }
})();
</script>
