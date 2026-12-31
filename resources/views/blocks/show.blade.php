@php
    $risk = $dossier['risk'] ?? ['score' => 0, 'level' => 'low', 'badge' => 'secondary', 'factors' => []];
    $totals = $dossier['totals'] ?? [];
    $vectors = $dossier['vectors'] ?? [];
    $topUris = $dossier['top_uris'] ?? [];
    $userAgents = $dossier['user_agents'] ?? [];
    $methods = $dossier['methods'] ?? [];
    $statuses = $dossier['statuses'] ?? [];
    $neighbors = $dossier['subnet_neighbors'] ?? [];
    $events = $dossier['events'] ?? collect();
    $journals = $dossier['journals'] ?? collect();
    $subnet = $dossier['subnet'] ?? null;
    $blockIp = (string) $block->ip;
@endphp

<div class="wafu-dossier d-flex flex-column gap-3" data-wafu-dossier-initialized="0">
    {{-- Header & Action Toolbar --}}
    <div class="card">
        <div class="card-body d-flex flex-wrap align-items-center justify-content-between gap-3">
            <div class="d-flex flex-column gap-1">
                <div class="d-flex flex-wrap align-items-center gap-2">
                    <code class="la-code fs-5 px-2 py-1">{{ $blockIp }}</code>
                    <button type="button" class="btn btn-sm btn-outline-secondary wafu-copy-btn" data-copy="{{ $blockIp }}" title="{{ trans('lavero-admin-wafu::wafu.copy_pattern') }}">
                        <i class="icon-copy me-1"></i>{{ trans('lavero-admin-wafu::wafu.copy_pattern') }}
                    </button>
                    @if($block->is_blocked)
                        <span class="la-pill la-pill--danger">{{ strtoupper(trans('lavero-admin-wafu::wafu.blocked')) }}</span>
                    @else
                        <span class="la-pill la-pill--success">{{ strtoupper(trans('lavero-admin-wafu::wafu.unblocked')) }}</span>
                    @endif
                    <span class="la-badge la-badge--{{ $risk['badge'] }}">
                        {{ trans('lavero-admin-wafu::wafu.risk_score') }}: {{ $risk['score'] }}/100 ({{ trans('lavero-admin-wafu::wafu.severity_' . $risk['level']) }})
                    </span>
                    <span class="la-badge la-badge--secondary">
                        {{ $dossier['is_cidr'] ? 'CIDR' : 'IP' }}
                    </span>
                    <span class="la-badge la-badge--{{ $dossier['is_auto_block'] ? 'warning' : 'info' }}">
                        {{ $dossier['is_auto_block'] ? trans('lavero-admin-wafu::wafu.block_type_auto') : trans('lavero-admin-wafu::wafu.block_type_manual') }}
                    </span>
                    @if($isWhitelisted)
                        <span class="la-badge la-badge--success">{{ trans('lavero-admin-wafu::wafu.whitelisted_badge') }}</span>
                    @endif
                </div>
                <div class="text-muted small">
                    <strong>{{ trans('lavero-admin-wafu::wafu.reason') }}:</strong>
                    {{ $block->reason ?: '—' }}
                    <span class="mx-2">&middot;</span>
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
    </div>

    {{-- KPI Row --}}
    <div class="row g-3">
        <div class="col-6 col-xl-3">
            <div class="card la-kpi h-100">
                <div class="card-body d-flex align-items-center justify-content-between gap-2">
                    <div>
                        <div class="text-muted small">{{ trans('lavero-admin-wafu::wafu.risk_score') }}</div>
                        <div class="fs-3 fw-bold la-tabular">{{ $risk['score'] }}<span class="fs-6 text-muted fw-normal"> / 100</span></div>
                        <div class="small text-muted">{{ trans('lavero-admin-wafu::wafu.severity_' . $risk['level']) }}</div>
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
                        <div class="text-muted small">{{ trans('lavero-admin-wafu::wafu.total_events') }}</div>
                        <div class="fs-3 fw-bold la-tabular">{{ $totals['events'] ?? 0 }}</div>
                        <div class="small text-muted">
                            {{ trans('lavero-admin-wafu::wafu.blocked') }}: {{ $totals['blocked'] ?? 0 }}
                            &middot; Report: {{ $totals['report'] ?? 0 }}
                        </div>
                    </div>
                    <div class="la-kpi-icon">
                        <i class="icon-list"></i>
                    </div>
                </div>
            </div>
        </div>

        <div class="col-6 col-xl-3">
            <div class="card la-kpi h-100">
                <div class="card-body d-flex align-items-center justify-content-between gap-2">
                    <div>
                        <div class="text-muted small">{{ trans('lavero-admin-wafu::wafu.journal_entries') }}</div>
                        <div class="fs-3 fw-bold la-tabular">{{ $totals['journals'] ?? 0 }}</div>
                        <div class="small text-muted">
                            {{ trans('lavero-admin-wafu::wafu.unique_ips') }}: {{ $totals['unique_ips'] ?? 0 }}
                        </div>
                    </div>
                    <div class="la-kpi-icon">
                        <i class="icon-book"></i>
                    </div>
                </div>
            </div>
        </div>

        <div class="col-6 col-xl-3">
            <div class="card la-kpi h-100">
                <div class="card-body d-flex align-items-center justify-content-between gap-2">
                    <div>
                        <div class="text-muted small">{{ trans('lavero-admin-wafu::wafu.unique_uris_vectors') }}</div>
                        <div class="fs-3 fw-bold la-tabular">{{ $totals['unique_uris'] ?? 0 }} <span class="fs-6 text-muted fw-normal">/ {{ $totals['unique_modules'] ?? 0 }}</span></div>
                        <div class="small text-muted">
                            {{ $dossier['last_seen'] ? $dossier['last_seen']->format('Y-m-d H:i') : '—' }}
                        </div>
                    </div>
                    <div class="la-kpi-icon">
                        <i class="icon-crosshairs"></i>
                    </div>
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
                    <span class="text-muted small">{{ count($vectors) }}</span>
                </div>
                <div class="card-body">
                    @if(empty($vectors))
                        <div class="la-empty py-4 text-center text-muted">
                            <i class="icon-shield-alt fs-3 d-block mb-2"></i>
                            {{ trans('lavero-admin-wafu::wafu.no_events_for_block') }}
                        </div>
                    @else
                        <div class="d-flex flex-column gap-3">
                            @foreach($vectors as $vec)
                                <div>
                                    <div class="d-flex justify-content-between align-items-center mb-1 small">
                                        <span class="fw-medium"><code class="la-code">{{ $vec['module'] }}</code></span>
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

                        @if(!empty($methods) || !empty($statuses))
                            <hr class="my-3">
                            <div class="d-flex flex-wrap gap-3 small">
                                @if(!empty($methods))
                                    <div>
                                        <span class="text-muted me-1">{{ trans('lavero-admin-wafu::wafu.method') }}:</span>
                                        @foreach($methods as $method => $cnt)
                                            <span class="la-badge la-badge--secondary me-1">{{ $method }}: {{ $cnt }}</span>
                                        @endforeach
                                    </div>
                                @endif
                                @if(!empty($statuses))
                                    <div>
                                        <span class="text-muted me-1">{{ trans('lavero-admin-wafu::wafu.status_code') }}:</span>
                                        @foreach($statuses as $code => $cnt)
                                            <span class="la-badge la-badge--{{ $code >= 400 ? 'danger' : 'secondary' }} me-1">{{ $code }}: {{ $cnt }}</span>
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
                        <span class="la-badge la-badge--secondary">{{ trans('lavero-admin-wafu::wafu.subnet') }}: {{ $subnet }}</span>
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
                                    @php $cls = $ua['classification']; @endphp
                                    <div class="d-flex align-items-start justify-content-between gap-2 p-2 rounded wafu-subtle-box">
                                        <div class="small text-break font-monospace">{{ $ua['value'] }}</div>
                                        <div class="d-flex align-items-center gap-1 flex-shrink-0">
                                            <span class="la-badge la-badge--{{ $cls['badge'] }}">{{ trans('lavero-admin-wafu::wafu.' . $cls['label_key']) }}</span>
                                            <span class="la-tabular small text-muted">&times;{{ $ua['count'] }}</span>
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
                                    <button type="submit" class="btn btn-sm btn-primary">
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
                        <div class="la-empty py-4 text-center text-muted">{{ trans('lavero-admin-wafu::wafu.no_data') }}</div>
                    @else
                        <div class="table-responsive">
                            <table class="table table-hover align-middle mb-0">
                                <thead>
                                    <tr>
                                        <th class="ps-3">{{ trans('lavero-admin-wafu::wafu.uri') }}</th>
                                        <th class="text-end pe-3">{{ trans('lavero-admin-wafu::wafu.hits') }}</th>
                                    </tr>
                                </thead>
                                <tbody>
                                    @foreach($topUris as $item)
                                        <tr>
                                            <td class="ps-3 text-break"><code class="la-code">{{ $item['uri'] }}</code></td>
                                            <td class="text-end pe-3 la-tabular">{{ $item['count'] }} <span class="text-muted small">({{ $item['percent'] }}%)</span></td>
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
                        <div class="la-empty py-4 text-center text-muted">{{ trans('lavero-admin-wafu::wafu.no_subnet_neighbors') }}</div>
                    @else
                        <div class="table-responsive">
                            <table class="table table-hover align-middle mb-0">
                                <thead>
                                    <tr>
                                        <th class="ps-3">{{ trans('lavero-admin-wafu::wafu.ip') }}</th>
                                        <th>{{ trans('lavero-admin-wafu::wafu.block_status') }}</th>
                                        <th class="text-end">{{ trans('lavero-admin-wafu::wafu.hits') }}</th>
                                        <th class="text-end pe-3">{{ trans('lavero-admin-wafu::wafu.last_seen') }}</th>
                                    </tr>
                                </thead>
                                <tbody>
                                    @foreach($neighbors as $neighbor)
                                        <tr>
                                            <td class="ps-3"><code class="la-code">{{ $neighbor['ip'] }}</code></td>
                                            <td>
                                                @if($neighbor['is_blocked'])
                                                    <span class="la-badge la-badge--danger">{{ trans('lavero-admin-wafu::wafu.blocked') }}</span>
                                                @else
                                                    <span class="la-badge la-badge--secondary">{{ trans('lavero-admin-wafu::wafu.active') }}</span>
                                                @endif
                                            </td>
                                            <td class="text-end la-tabular">{{ $neighbor['events_count'] }}</td>
                                            <td class="text-end pe-3 la-tabular small text-muted">{{ $neighbor['last_seen'] }}</td>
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

    {{-- Timeline Tabs: Events & Attacker Journal --}}
    <div class="card">
        <div class="card-header d-flex flex-wrap align-items-center justify-content-between gap-2 pb-0 border-bottom-0">
            <div class="la-tabs" role="tablist">
                <button type="button" class="la-tabs__item is-active" data-wafu-tab="events" role="tab">
                    {{ trans('lavero-admin-wafu::wafu.events') }}
                    <span class="la-badge la-badge--secondary ms-1">{{ $events->count() }}</span>
                </button>
                <button type="button" class="la-tabs__item" data-wafu-tab="journal" role="tab">
                    {{ trans('lavero-admin-wafu::wafu.journal_title') }}
                    <span class="la-badge la-badge--secondary ms-1">{{ $journals->count() }}</span>
                </button>
            </div>
        </div>

        <div class="card-body p-0">
            <div data-wafu-panel="events">
                @if($events->isEmpty())
                    <div class="la-empty py-4 text-center text-muted">{{ trans('lavero-admin-wafu::wafu.no_events_for_block') }}</div>
                @else
                    <div class="table-responsive">
                        <table class="table table-hover align-middle mb-0">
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
                                    <tr>
                                        <td class="ps-3 la-tabular small text-nowrap">{{ $event->created_at ? $event->created_at->format('Y-m-d H:i:s') : '' }}</td>
                                        <td><code class="la-code">{{ $event->ip }}</code></td>
                                        <td><span class="la-badge la-badge--secondary">{{ $event->method }}</span></td>
                                        <td class="text-break small" title="{{ $event->uri }}">{{ \Illuminate\Support\Str::limit((string) $event->uri, 55) }}</td>
                                        <td><code class="la-code">{{ $event->module }}</code></td>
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

            <div data-wafu-panel="journal" class="d-none">
                @if($journals->isEmpty())
                    <div class="la-empty py-4 text-center text-muted">{{ trans('lavero-admin-wafu::wafu.no_journal_for_block') }}</div>
                @else
                    <div class="table-responsive">
                        <table class="table table-hover align-middle mb-0">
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
                                    <tr>
                                        <td class="ps-3 la-tabular small text-nowrap">{{ $entry->created_at ? $entry->created_at->format('Y-m-d H:i:s') : '' }}</td>
                                        <td><code class="la-code">{{ $entry->ip }}</code></td>
                                        <td><span class="la-badge la-badge--secondary">{{ $entry->method }}</span></td>
                                        <td class="text-break small" title="{{ $entry->uri }}">{{ \Illuminate\Support\Str::limit((string) $entry->uri, 55) }}</td>
                                        <td><span class="la-badge la-badge--{{ $entry->watch === 'trigger' ? 'warning' : 'secondary' }}">{{ $entry->watch }}</span></td>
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
        </div>
    </div>
</div>

<style>
.wafu-dossier .wafu-progress {
    height: 8px;
    background-color: var(--la-surface-subtle);
    border-radius: var(--la-radius-pill);
}
.wafu-dossier .wafu-subtle-box {
    background-color: var(--la-surface-subtle);
    border: 1px solid var(--la-border);
}
@media (max-width: 767.98px) {
    .wafu-dossier .card-body {
        padding: var(--la-space-3);
    }
}
</style>

<script>
(function () {
    function initWafuDossier() {
        document.querySelectorAll('.wafu-dossier[data-wafu-dossier-initialized="0"]').forEach(function (root) {
            root.setAttribute('data-wafu-dossier-initialized', '1');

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

            root.querySelectorAll('.wafu-copy-btn').forEach(function (btn) {
                btn.addEventListener('click', function () {
                    var text = btn.getAttribute('data-copy') || '';
                    if (!text) return;
                    if (navigator.clipboard && navigator.clipboard.writeText) {
                        navigator.clipboard.writeText(text).then(function () {
                            var orig = btn.innerHTML;
                            btn.innerHTML = '<i class="icon-check me-1"></i>{{ trans('lavero-admin-wafu::wafu.copied') }}';
                            setTimeout(function () { btn.innerHTML = orig; }, 1200);
                        });
                    }
                });
            });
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
