<form action="{{ route('wafu.settings.save') }}" method="POST" class="p-3">
    @csrf

    <div class="d-flex align-items-center gap-2 py-2 px-3 mb-3 rounded-3 border small text-muted" style="background: var(--la-surface-subtle);">
        <i class="icon-bolt text-warning"></i>
        <span>{{ trans('lavero-admin-wafu::wafu.cache_info_note') }}</span>
    </div>

    <ul class="nav nav-tabs mb-4" id="wafuSettingsTabs" role="tablist">
        <li class="nav-item" role="presentation">
            <button class="nav-link active" id="wafu-general-tab" data-bs-toggle="tab" data-bs-target="#wafu-general-pane" type="button" role="tab">
                <i class="icon-sliders-h me-1"></i> {{ trans('lavero-admin-wafu::wafu.tab_general') }}
            </button>
        </li>
        <li class="nav-item" role="presentation">
            <button class="nav-link" id="wafu-modules-tab" data-bs-toggle="tab" data-bs-target="#wafu-modules-pane" type="button" role="tab">
                <i class="icon-shield-alt me-1"></i> {{ trans('lavero-admin-wafu::wafu.tab_modules') }}
            </button>
        </li>
    </ul>

    <div class="tab-content" id="wafuSettingsTabsContent">
        <div class="tab-pane fade show active" id="wafu-general-pane" role="tabpanel">
            <div class="row mb-4">
                <div class="col-md-12">
                    <h5 class="border-bottom pb-2 fw-bold d-flex align-items-center">
                        <span class="la-badge la-badge--primary-soft me-2"><i class="icon-sliders-h"></i></span>
                        {{ trans('lavero-admin-wafu::wafu.general_protection') }}
                    </h5>
                </div>
            </div>

            <div class="row mb-3">
                <label class="col-sm-3 col-form-label fw-bold">{{ trans('lavero-admin-wafu::wafu.master_switch') }}</label>
                <div class="col-sm-9 d-flex align-items-center">
                    <div class="form-check form-switch fs-5">
                        <input class="form-check-input" type="checkbox" name="enabled" value="1" id="wafuEnabled" {{ !empty($settings['enabled']) ? 'checked' : '' }}>
                        <label class="form-check-label fs-6 ms-2" for="wafuEnabled">{{ trans('lavero-admin-wafu::wafu.enable_waf') }}</label>
                    </div>
                </div>
            </div>

            <div class="row mb-3">
                <label class="col-sm-3 col-form-label fw-bold">{{ trans('lavero-admin-wafu::wafu.operating_mode') }}</label>
                <div class="col-sm-9">
                    <div class="form-check mb-2">
                        <input class="form-check-input" type="radio" name="mode" id="modeEnforce" value="enforce" {{ ($settings['mode'] ?? 'enforce') === 'enforce' ? 'checked' : '' }}>
                        <label class="form-check-label" for="modeEnforce">
                            <span class="la-badge la-badge--danger me-1">{{ trans('lavero-admin-wafu::wafu.mode_enforce') }}</span> {{ trans('lavero-admin-wafu::wafu.mode_enforce_desc') }}
                        </label>
                    </div>
                    <div class="form-check">
                        <input class="form-check-input" type="radio" name="mode" id="modeReport" value="report" {{ ($settings['mode'] ?? '') === 'report' ? 'checked' : '' }}>
                        <label class="form-check-label" for="modeReport">
                            <span class="la-badge la-badge--info me-1">{{ trans('lavero-admin-wafu::wafu.mode_report') }}</span> {{ trans('lavero-admin-wafu::wafu.mode_report_desc') }}
                        </label>
                    </div>
                </div>
            </div>

            <div class="row mb-3">
                <label class="col-sm-3 col-form-label fw-bold">{{ trans('lavero-admin-wafu::wafu.trust_headers') }}</label>
                <div class="col-sm-9 d-flex align-items-center">
                    <div class="form-check form-switch fs-5">
                        <input class="form-check-input" type="checkbox" name="trust_forwarded_headers" value="1" id="trustHeaders" {{ !empty($settings['trust_forwarded_headers']) ? 'checked' : '' }}>
                        <label class="form-check-label fs-6 ms-2" for="trustHeaders">{{ trans('lavero-admin-wafu::wafu.trust_headers_desc') }}</label>
                    </div>
                </div>
            </div>

            <div class="row mb-4">
                <label class="col-sm-3 col-form-label fw-bold">{{ trans('lavero-admin-wafu::wafu.trusted_proxies') }}</label>
                <div class="col-sm-9">
                    <textarea class="form-control font-monospace small" name="trusted_proxies" rows="3" placeholder="127.0.0.1&#10;10.0.0.0/8&#10;172.16.0.0/12">{{ $settings['trusted_proxies'] ?? '' }}</textarea>
                    <div class="form-text">{{ trans('lavero-admin-wafu::wafu.trusted_proxies_help') }}</div>
                </div>
            </div>

            <div class="row mb-4 mt-4">
                <div class="col-md-12">
                    <h5 class="border-bottom pb-2 fw-bold d-flex align-items-center">
                        <span class="la-badge la-badge--primary-soft me-2"><i class="icon-search"></i></span>
                        {{ trans('lavero-admin-wafu::wafu.inspection_title') }}
                    </h5>
                </div>
            </div>

            <div class="row mb-4">
                <label class="col-sm-3 col-form-label fw-bold">{{ trans('lavero-admin-wafu::wafu.inspection_limits') }}</label>
                <div class="col-sm-9">
                    <div class="row g-3">
                        @foreach(['max_bytes', 'max_items', 'max_depth', 'pcre_match_limit', 'pcre_depth_limit'] as $limitKey)
                            <div class="col-sm-6 col-lg-4">
                                <label class="form-label small fw-semibold mb-1" for="inspection_{{ $limitKey }}">{{ trans('lavero-admin-wafu::wafu.inspection_' . $limitKey) }}</label>
                                <input type="number" min="1" class="form-control" id="inspection_{{ $limitKey }}" name="inspection_{{ $limitKey }}" value="{{ $settings['inspection'][$limitKey] ?? '' }}">
                            </div>
                        @endforeach
                    </div>
                    <div class="form-text">{{ trans('lavero-admin-wafu::wafu.inspection_help') }}</div>
                </div>
            </div>

            <div class="row mb-4 mt-4">
                <div class="col-md-12">
                    <h5 class="border-bottom pb-2 fw-bold d-flex align-items-center">
                        <span class="la-badge la-badge--primary-soft me-2"><i class="icon-book"></i></span>
                        {{ trans('lavero-admin-wafu::wafu.access_log_title') }}
                    </h5>
                </div>
            </div>

            <div class="row mb-3">
                <label class="col-sm-3 col-form-label fw-bold">{{ trans('lavero-admin-wafu::wafu.access_log_enabled') }}</label>
                <div class="col-sm-9 d-flex align-items-center">
                    <div class="form-check form-switch fs-5">
                        <input class="form-check-input" type="checkbox" name="access_log_enabled" value="1" id="wafuAccessLog" {{ !empty($settings['access_log_enabled']) ? 'checked' : '' }}>
                        <label class="form-check-label fs-6 ms-2" for="wafuAccessLog">{{ trans('lavero-admin-wafu::wafu.access_log_enabled_desc') }}</label>
                    </div>
                </div>
            </div>

            <div class="row mb-3">
                <label class="col-sm-3 col-form-label fw-bold" for="wafuAccessLogTrack">{{ trans('lavero-admin-wafu::wafu.access_log_track') }}</label>
                <div class="col-sm-9 col-md-4">
                    <input type="number" min="1" max="10080" class="form-control" id="wafuAccessLogTrack" name="access_log_track_minutes" value="{{ $settings['access_log_track_minutes'] ?? 60 }}">
                </div>
            </div>

            <div class="row mb-3">
                <label class="col-sm-3 col-form-label fw-bold">{{ trans('lavero-admin-wafu::wafu.access_log_driver') }}</label>
                <div class="col-sm-9">
                    <div class="form-check mb-2">
                        <input class="form-check-input" type="radio" name="access_log_driver" id="wafuJournalDatabase" value="database" {{ ($settings['access_log_driver'] ?? 'database') === 'database' ? 'checked' : '' }}>
                        <label class="form-check-label" for="wafuJournalDatabase">
                            <span class="la-badge la-badge--primary-soft me-1">{{ trans('lavero-admin-wafu::wafu.access_log_driver_database') }}</span>
                            {{ trans('lavero-admin-wafu::wafu.access_log_driver_database_desc') }}
                        </label>
                    </div>
                    <div class="form-check">
                        <input class="form-check-input" type="radio" name="access_log_driver" id="wafuJournalLaravel" value="laravel" {{ ($settings['access_log_driver'] ?? '') === 'laravel' ? 'checked' : '' }}>
                        <label class="form-check-label" for="wafuJournalLaravel">
                            <span class="la-badge la-badge--neutral me-1">{{ trans('lavero-admin-wafu::wafu.access_log_driver_laravel') }}</span>
                            {{ trans('lavero-admin-wafu::wafu.access_log_driver_laravel_desc') }}
                        </label>
                    </div>
                    <div class="form-text">{{ trans('lavero-admin-wafu::wafu.access_log_help') }} <a href="{{ admin_url('wafu/journal') }}">{{ trans('lavero-admin-wafu::wafu.journal_open') }}</a></div>
                </div>
            </div>

            <div class="row mb-4">
                <label class="col-sm-3 col-form-label fw-bold" for="wafuAccessLogChannel">{{ trans('lavero-admin-wafu::wafu.access_log_channel') }}</label>
                <div class="col-sm-9 col-md-4">
                    <input type="text" maxlength="64" class="form-control font-monospace" id="wafuAccessLogChannel" name="access_log_channel" value="{{ $settings['access_log_channel'] ?? '' }}" placeholder="stack">
                    <div class="form-text">{{ trans('lavero-admin-wafu::wafu.access_log_channel_help') }}</div>
                </div>
            </div>

            <div class="row mb-4 mt-4">
                <div class="col-md-12">
                    <h5 class="border-bottom pb-2 fw-bold d-flex align-items-center">
                        <span class="la-badge la-badge--primary-soft me-2"><i class="icon-cloud-download-alt"></i></span>
                        {{ trans('lavero-admin-wafu::wafu.remote_rules_title') }}
                    </h5>
                </div>
            </div>

            <div class="row mb-3">
                <label class="col-sm-3 col-form-label fw-bold">{{ trans('lavero-admin-wafu::wafu.remote_rules_enabled') }}</label>
                <div class="col-sm-9 d-flex align-items-center">
                    <div class="form-check form-switch fs-5">
                        <input class="form-check-input" type="checkbox" name="remote_rules_enabled" value="1" id="wafuRemoteRules" {{ !empty($remoteStatus['enabled']) ? 'checked' : '' }}>
                        <label class="form-check-label fs-6 ms-2" for="wafuRemoteRules">{{ trans('lavero-admin-wafu::wafu.remote_rules_enabled_desc') }}</label>
                    </div>
                </div>
            </div>

            <div class="row mb-3">
                <label class="col-sm-3 col-form-label fw-bold" for="wafuRemoteEndpoint">{{ trans('lavero-admin-wafu::wafu.remote_rules_endpoint') }}</label>
                <div class="col-sm-9">
                    <input type="url" class="form-control font-monospace small" id="wafuRemoteEndpoint" name="remote_rules_endpoint" value="{{ $remoteStatus['endpoint'] ?? '' }}" placeholder="https://raw.githubusercontent.com/BespredeL/wafu/refs/heads/master/ruleset.json">
                    <div class="form-text">{{ trans('lavero-admin-wafu::wafu.remote_rules_endpoint_help') }}</div>
                </div>
            </div>

            <div class="row mb-3">
                <label class="col-sm-3 col-form-label fw-bold">{{ trans('lavero-admin-wafu::wafu.remote_rules_merge') }}</label>
                <div class="col-sm-9 col-md-6">
                    <select name="remote_rules_merge_strategy" class="form-select">
                        <option value="remote_wins" {{ ($remoteStatus['merge_strategy'] ?? 'remote_wins') === 'remote_wins' ? 'selected' : '' }}>{{ trans('lavero-admin-wafu::wafu.remote_rules_merge_remote') }}</option>
                        <option value="local_wins" {{ ($remoteStatus['merge_strategy'] ?? '') === 'local_wins' ? 'selected' : '' }}>{{ trans('lavero-admin-wafu::wafu.remote_rules_merge_local') }}</option>
                    </select>
                </div>
            </div>

            <div class="row mb-3">
                <label class="col-sm-3 col-form-label fw-bold" for="wafuRemoteTtl">{{ trans('lavero-admin-wafu::wafu.remote_rules_max_ttl') }}</label>
                <div class="col-sm-9 col-md-4">
                    <input type="number" min="0" class="form-control" id="wafuRemoteTtl" name="remote_rules_max_ttl" value="{{ $remoteStatus['max_ttl'] ?? 86400 }}">
                    <div class="form-text">{{ trans('lavero-admin-wafu::wafu.remote_rules_max_ttl_help') }}</div>
                </div>
            </div>

            <div class="row mb-3">
                <label class="col-sm-3 col-form-label fw-bold">{{ trans('lavero-admin-wafu::wafu.remote_rules_cache_fallback') }}</label>
                <div class="col-sm-9 d-flex align-items-center">
                    <div class="form-check form-switch fs-5">
                        <input class="form-check-input" type="checkbox" name="remote_rules_use_cache_on_error" value="1" id="wafuRemoteCacheFallback" {{ !empty($remoteStatus['use_cache_on_error']) ? 'checked' : '' }}>
                        <label class="form-check-label fs-6 ms-2" for="wafuRemoteCacheFallback">{{ trans('lavero-admin-wafu::wafu.remote_rules_cache_fallback_desc') }}</label>
                    </div>
                </div>
            </div>

            <div class="row mb-3">
                <label class="col-sm-3 col-form-label fw-bold" for="wafuRemoteHeaders">{{ trans('lavero-admin-wafu::wafu.remote_rules_headers') }}</label>
                <div class="col-sm-9">
                    <textarea class="form-control font-monospace small" id="wafuRemoteHeaders" name="remote_rules_headers" rows="3" placeholder="X-WAF-KEY: secret">{{ $remoteStatus['headers'] ?? '' }}</textarea>
                    <div class="form-text">{{ trans('lavero-admin-wafu::wafu.remote_rules_headers_help') }}</div>
                </div>
            </div>

            <div class="row mb-4">
                <label class="col-sm-3 col-form-label fw-bold">{{ trans('lavero-admin-wafu::wafu.remote_rules_status') }}</label>
                <div class="col-sm-9">
                    <div class="border rounded-3 p-3 small" style="background: var(--la-surface-subtle);">
                        @if(!empty($remoteStatus['cached']))
                            <div>{{ trans('lavero-admin-wafu::wafu.remote_rules_fetched_at') }}: <span class="font-monospace">{{ $remoteStatus['fetched_at'] }}</span></div>
                            <div>{{ trans('lavero-admin-wafu::wafu.remote_rules_ttl') }}: <span class="font-monospace">{{ $remoteStatus['ttl'] }}</span></div>
                            @if(!empty($remoteStatus['etag']))
                                <div class="text-truncate">ETag: <span class="font-monospace">{{ $remoteStatus['etag'] }}</span></div>
                            @endif
                        @else
                            <div class="text-muted">{{ trans('lavero-admin-wafu::wafu.remote_rules_not_cached') }}</div>
                        @endif
                    </div>
                    <button type="submit" class="btn btn-outline-primary mt-3" name="wafu_action" value="refresh_remote">
                        <i class="icon-sync me-1"></i> {{ trans('lavero-admin-wafu::wafu.remote_rules_refresh') }}
                    </button>
                    <div class="form-text">{{ trans('lavero-admin-wafu::wafu.remote_rules_refresh_help') }}</div>
                </div>
            </div>

            <div class="row mb-4 mt-4">
                <div class="col-md-12">
                    <h5 class="border-bottom pb-2 fw-bold d-flex align-items-center">
                        <span class="la-badge la-badge--primary-soft me-2"><i class="icon-ban"></i></span>
                        {{ trans('lavero-admin-wafu::wafu.auto_block_title') }}
                    </h5>
                </div>
            </div>

            <div class="row mb-3">
                <label class="col-sm-3 col-form-label fw-bold">{{ trans('lavero-admin-wafu::wafu.auto_block_enabled') }}</label>
                <div class="col-sm-9 d-flex align-items-center">
                    <div class="form-check form-switch fs-5">
                        <input class="form-check-input" type="checkbox" name="auto_block_enabled" value="1" id="wafuAutoBlock" {{ !empty($settings['auto_block_enabled']) ? 'checked' : '' }}>
                        <label class="form-check-label fs-6 ms-2" for="wafuAutoBlock">{{ trans('lavero-admin-wafu::wafu.auto_block_enabled_desc') }}</label>
                    </div>
                </div>
            </div>

            <div class="row mb-4">
                <label class="col-sm-3 col-form-label fw-bold">{{ trans('lavero-admin-wafu::wafu.auto_block_rules') }}</label>
                <div class="col-sm-9">
                    <div class="row g-3">
                        <div class="col-sm-6">
                            <label class="form-label small fw-semibold mb-1">{{ trans('lavero-admin-wafu::wafu.auto_block_threshold') }}</label>
                            <input type="number" min="1" max="1000" class="form-control" name="auto_block_threshold" value="{{ $settings['auto_block_threshold'] ?? 5 }}">
                        </div>
                        <div class="col-sm-6">
                            <label class="form-label small fw-semibold mb-1">{{ trans('lavero-admin-wafu::wafu.auto_block_window') }}</label>
                            <input type="number" min="1" max="10080" class="form-control" name="auto_block_window_minutes" value="{{ $settings['auto_block_window_minutes'] ?? 10 }}">
                        </div>
                    </div>
                    <div class="form-text">{{ trans('lavero-admin-wafu::wafu.auto_block_help') }}</div>
                </div>
            </div>

            <div class="row mb-4 mt-4">
                <div class="col-md-12">
                    <h5 class="border-bottom pb-2 fw-bold d-flex align-items-center">
                        <span class="la-badge la-badge--primary-soft me-2"><i class="icon-filter"></i></span>
                        {{ trans('lavero-admin-wafu::wafu.exclusions_title') }}
                    </h5>
                </div>
            </div>

            <div class="row mb-3">
                <label class="col-sm-3 col-form-label fw-bold">{{ trans('lavero-admin-wafu::wafu.whitelisted_ips') }}</label>
                <div class="col-sm-9">
                    <textarea class="form-control font-monospace small" name="whitelisted_ips" rows="3" placeholder="127.0.0.1&#10;192.168.1.0/24">{{ $settings['whitelisted_ips'] ?? '' }}</textarea>
                    <div class="form-text">{{ trans('lavero-admin-wafu::wafu.whitelisted_ips_help') }}</div>
                </div>
            </div>

            <div class="row mb-3">
                <label class="col-sm-3 col-form-label fw-bold">{{ trans('lavero-admin-wafu::wafu.excluded_routes') }}</label>
                <div class="col-sm-9">
                    <textarea class="form-control font-monospace small" name="excluded_routes" rows="3" placeholder="cp25*&#10;api/webhooks/*&#10;/login">{{ $settings['excluded_routes'] ?? '' }}</textarea>
                    <div class="form-text">{{ trans('lavero-admin-wafu::wafu.excluded_routes_help') }}</div>
                </div>
            </div>

            <div class="row mb-3">
                <label class="col-sm-3 col-form-label fw-bold">{{ trans('lavero-admin-wafu::wafu.ignored_fields') }}</label>
                <div class="col-sm-9">
                    <textarea class="form-control font-monospace small" name="ignored_fields" rows="2" placeholder="content, html, description">{{ $settings['ignored_fields'] ?? '' }}</textarea>
                    <div class="form-text">{{ trans('lavero-admin-wafu::wafu.ignored_fields_help') }}</div>
                </div>
            </div>

            <div class="row mb-3">
                <label class="col-sm-3 col-form-label fw-bold">{{ trans('lavero-admin-wafu::wafu.sensitive_fields') }}</label>
                <div class="col-sm-9">
                    <textarea class="form-control font-monospace small" name="sensitive_fields" rows="2" placeholder="pin, secret_code">{{ $settings['sensitive_fields'] ?? '' }}</textarea>
                    <div class="form-text">{{ trans('lavero-admin-wafu::wafu.sensitive_fields_help') }}</div>
                </div>
            </div>
        </div>

        <div class="tab-pane fade" id="wafu-modules-pane" role="tabpanel">
            <div class="row mb-4">
                <div class="col-md-12">
                    <h5 class="border-bottom pb-2 fw-bold d-flex align-items-center">
                        <span class="la-badge la-badge--primary-soft me-2"><i class="icon-shield-alt"></i></span>
                        {{ trans('lavero-admin-wafu::wafu.security_modules') }}
                    </h5>
                </div>
            </div>

            <div class="row g-3 mb-4">
                @foreach($modulesData as $key => $mod)
                    @php
                        $isPatternMod = in_array($key, ['sql_injection', 'xss', 'rce', 'lfi', 'path_traversal', 'bad_bots'], true);
                        $hasTargets = in_array($key, ['sql_injection', 'xss', 'rce', 'lfi', 'path_traversal'], true);
                        $isConfigurable = $isPatternMod || in_array($key, ['rate_limit', 'not_found_abuse'], true);
                    @endphp
                    <div class="col-lg-6 col-12 mb-2">
                        <div class="card wafu-module-card h-100 shadow-sm border">
                            <div class="card-body d-flex flex-column p-4">
                                <div class="d-flex align-items-start justify-content-between mb-3">
                                    <div class="d-flex align-items-center">
                                        <div class="wafu-mod-icon-wrapper rounded-3 bg-{{ $mod['color'] }}-subtle text-{{ $mod['color'] }} p-2 me-3 d-flex align-items-center justify-content-center" style="width: 44px; height: 44px; font-size: 1.25rem;">
                                            <i class="{{ $mod['icon'] }}"></i>
                                        </div>
                                        <div>
                                            <h6 class="card-title fw-bold mb-1">{{ $mod['title'] }}</h6>
                                            <div class="d-flex align-items-center gap-2">
                                                <span class="badge bg-secondary-subtle text-secondary border px-2 py-1" style="font-size: 0.725rem;">
                                                    {{ is_numeric($mod['pattern_count']) ? $mod['pattern_count'] . ' ' . trans('lavero-admin-wafu::wafu.rules') : $mod['pattern_count'] }}
                                                </span>
                                            </div>
                                        </div>
                                    </div>
                                    <div class="form-check form-switch fs-4 ms-2 mb-0">
                                        <input class="form-check-input" type="checkbox" name="{{ $mod['setting_key'] }}" value="1" id="switch_{{ $key }}" {{ !empty($mod['enabled']) ? 'checked' : '' }}>
                                    </div>
                                </div>

                                <p class="card-text text-muted small flex-grow-1 mb-3" style="line-height: 1.55;">
                                    {{ $mod['description'] }}
                                </p>

                                @if($isConfigurable)
                                    <div class="collapse mb-3" id="config_{{ $key }}">
                                        <div class="p-3 rounded-3 border small" style="background: var(--la-surface-subtle);">
                                            @if($isPatternMod)
                                                <div class="mb-2">
                                                    <label class="form-label fw-semibold mb-1">{{ trans('lavero-admin-wafu::wafu.module_action') }}</label>
                                                    <select name="mod_{{ $key }}_action" class="form-select form-select-sm">
                                                        <option value="block" {{ ($settings["mod_{$key}_action"] ?? 'block') === 'block' ? 'selected' : '' }}>{{ trans('lavero-admin-wafu::wafu.action_block') }}</option>
                                                        <option value="challenge" {{ ($settings["mod_{$key}_action"] ?? '') === 'challenge' ? 'selected' : '' }}>{{ trans('lavero-admin-wafu::wafu.action_challenge') }}</option>
                                                        <option value="log" {{ ($settings["mod_{$key}_action"] ?? '') === 'log' ? 'selected' : '' }}>{{ trans('lavero-admin-wafu::wafu.action_log') }}</option>
                                                    </select>
                                                </div>

                                                @if($hasTargets)
                                                    <div class="mb-2">
                                                        <label class="form-label fw-semibold mb-1">{{ trans('lavero-admin-wafu::wafu.inspection_targets') }}</label>
                                                        <div class="d-flex flex-wrap gap-2">
                                                            @foreach(['query', 'body', 'cookies', 'uri', 'headers'] as $target)
                                                                <div class="form-check form-check-inline m-0">
                                                                    <input class="form-check-input" type="checkbox" name="mod_{{ $key }}_targets[]" value="{{ $target }}" id="target_{{ $key }}_{{ $target }}" {{ in_array($target, (array) ($settings["mod_{$key}_targets"] ?? []), true) ? 'checked' : '' }}>
                                                                    <label class="form-check-label font-monospace" for="target_{{ $key }}_{{ $target }}">{{ $target }}</label>
                                                                </div>
                                                            @endforeach
                                                        </div>
                                                    </div>
                                                @endif

                                                <div>
                                                    <label class="form-label fw-semibold mb-1">{{ trans('lavero-admin-wafu::wafu.custom_patterns') }}</label>
                                                    <textarea name="mod_{{ $key }}_custom_patterns" class="form-control form-control-sm font-monospace" rows="2" placeholder="/custom_rule/i">{{ $settings["mod_{$key}_custom_patterns"] ?? '' }}</textarea>
                                                    <div class="form-text" style="font-size: 0.72rem;">{{ trans('lavero-admin-wafu::wafu.custom_patterns_help') }}</div>
                                                </div>
                                            @elseif($key === 'rate_limit')
                                                <div class="row g-2">
                                                    <div class="col-6">
                                                        <label class="form-label fw-semibold mb-1">{{ trans('lavero-admin-wafu::wafu.rate_limit_max') }}</label>
                                                        <input type="number" min="1" name="rate_limit_limit" class="form-control form-control-sm" value="{{ $settings['rate_limit_limit'] ?? 120 }}">
                                                    </div>
                                                    <div class="col-6">
                                                        <label class="form-label fw-semibold mb-1">{{ trans('lavero-admin-wafu::wafu.interval_seconds') }}</label>
                                                        <input type="number" min="1" name="rate_limit_interval" class="form-control form-control-sm" value="{{ $settings['rate_limit_interval'] ?? 60 }}">
                                                    </div>
                                                    <div class="col-6">
                                                        <label class="form-label fw-semibold mb-1">{{ trans('lavero-admin-wafu::wafu.key_by') }}</label>
                                                        <select name="rate_limit_key_by" class="form-select form-select-sm">
                                                            <option value="ip" {{ ($settings['rate_limit_key_by'] ?? 'ip') === 'ip' ? 'selected' : '' }}>{{ trans('lavero-admin-wafu::wafu.key_by_ip') }}</option>
                                                            <option value="ip+uri" {{ ($settings['rate_limit_key_by'] ?? '') === 'ip+uri' ? 'selected' : '' }}>{{ trans('lavero-admin-wafu::wafu.key_by_ip_uri') }}</option>
                                                        </select>
                                                    </div>
                                                    <div class="col-6">
                                                        <label class="form-label fw-semibold mb-1">{{ trans('lavero-admin-wafu::wafu.module_action') }}</label>
                                                        <select name="rate_limit_action" class="form-select form-select-sm">
                                                            <option value="challenge" {{ ($settings['rate_limit_action'] ?? 'challenge') === 'challenge' ? 'selected' : '' }}>{{ trans('lavero-admin-wafu::wafu.action_challenge') }}</option>
                                                            <option value="block" {{ ($settings['rate_limit_action'] ?? '') === 'block' ? 'selected' : '' }}>{{ trans('lavero-admin-wafu::wafu.action_block') }}</option>
                                                            <option value="log" {{ ($settings['rate_limit_action'] ?? '') === 'log' ? 'selected' : '' }}>{{ trans('lavero-admin-wafu::wafu.action_log') }}</option>
                                                        </select>
                                                    </div>
                                                </div>
                                            @elseif($key === 'not_found_abuse')
                                                <div class="row g-2">
                                                    <div class="col-6">
                                                        <label class="form-label fw-semibold mb-1">{{ trans('lavero-admin-wafu::wafu.not_found_max') }}</label>
                                                        <input type="number" min="1" name="not_found_threshold" class="form-control form-control-sm" value="{{ $settings['not_found_threshold'] ?? 20 }}">
                                                    </div>
                                                    <div class="col-6">
                                                        <label class="form-label fw-semibold mb-1">{{ trans('lavero-admin-wafu::wafu.interval_seconds') }}</label>
                                                        <input type="number" min="1" name="not_found_interval" class="form-control form-control-sm" value="{{ $settings['not_found_interval'] ?? 300 }}">
                                                    </div>
                                                    <div class="col-6">
                                                        <label class="form-label fw-semibold mb-1">{{ trans('lavero-admin-wafu::wafu.key_by') }}</label>
                                                        <select name="not_found_key_by" class="form-select form-select-sm">
                                                            <option value="ip" {{ ($settings['not_found_key_by'] ?? 'ip') === 'ip' ? 'selected' : '' }}>{{ trans('lavero-admin-wafu::wafu.key_by_ip') }}</option>
                                                            <option value="ip+uri" {{ ($settings['not_found_key_by'] ?? '') === 'ip+uri' ? 'selected' : '' }}>{{ trans('lavero-admin-wafu::wafu.key_by_ip_uri') }}</option>
                                                        </select>
                                                    </div>
                                                    <div class="col-6">
                                                        <label class="form-label fw-semibold mb-1">{{ trans('lavero-admin-wafu::wafu.module_action') }}</label>
                                                        <select name="not_found_action" class="form-select form-select-sm">
                                                            <option value="block" {{ ($settings['not_found_action'] ?? 'block') === 'block' ? 'selected' : '' }}>{{ trans('lavero-admin-wafu::wafu.action_block') }}</option>
                                                            <option value="challenge" {{ ($settings['not_found_action'] ?? '') === 'challenge' ? 'selected' : '' }}>{{ trans('lavero-admin-wafu::wafu.action_challenge') }}</option>
                                                            <option value="log" {{ ($settings['not_found_action'] ?? '') === 'log' ? 'selected' : '' }}>{{ trans('lavero-admin-wafu::wafu.action_log') }}</option>
                                                        </select>
                                                    </div>
                                                </div>
                                            @endif
                                        </div>
                                    </div>
                                @endif

                                <div class="d-flex align-items-center justify-content-between pt-3 border-top mt-auto gap-2">
                                    <div class="text-truncate me-auto">
                                        <span class="la-badge la-badge--neutral small" title="{{ implode(', ', $mod['targets']) }}">
                                            <i class="icon-bullseye text-muted me-1"></i>{{ trans_choice('lavero-admin-wafu::wafu.targets_scope', count($mod['targets']), ['count' => count($mod['targets'])]) }}
                                        </span>
                                    </div>
                                    @if($isConfigurable)
                                        <button type="button" class="btn btn-sm btn-outline-primary px-2 py-1 d-inline-flex align-items-center" data-bs-toggle="collapse" data-bs-target="#config_{{ $key }}" aria-expanded="false">
                                            <i class="icon-sliders-h me-1"></i>
                                            <span>{{ trans('lavero-admin-wafu::wafu.configure_rules') }}</span>
                                        </button>
                                    @endif
                                    <button type="button" class="btn btn-sm btn-outline-secondary px-2 py-1 wafu-view-rules-btn d-inline-flex align-items-center" data-module="{{ $key }}">
                                        <i class="icon-code me-1 text-primary"></i>
                                        <span>{{ trans('lavero-admin-wafu::wafu.rules') }}</span>
                                    </button>
                                </div>
                            </div>
                        </div>
                    </div>
                @endforeach
            </div>
        </div>
    </div>

    <div class="d-flex justify-content-end mt-4 pt-3 border-top">
        <button type="submit" class="btn btn-primary px-4 shadow-sm">
            <i class="icon-save me-1"></i> {{ trans('lavero-admin-wafu::wafu.save_settings') }}
        </button>
    </div>
</form>

<!-- Modal: View Module Rules & Signatures -->
<div class="modal fade" id="wafuRulesModal" tabindex="-1" aria-labelledby="wafuRulesModalLabel" aria-hidden="true">
    <div class="modal-dialog modal-lg modal-dialog-scrollable">
        <div class="modal-content shadow border-0" style="border-radius: 12px;">
            <div class="modal-header border-bottom py-3 px-4">
                <div class="d-flex align-items-center">
                    <div id="modalModuleIconWrap" class="rounded-3 p-2 me-3 d-flex align-items-center justify-content-center" style="width: 40px; height: 40px; font-size: 1.2rem;">
                        <i id="modalModuleIcon"></i>
                    </div>
                    <div>
                        <h5 class="modal-title fw-bold mb-0" id="wafuRulesModalLabel"></h5>
                        <small class="text-muted" id="modalModuleDesc"></small>
                    </div>
                </div>
                <button type="button" class="btn-close" data-bs-dismiss="modal" aria-label="{{ trans('admin.close') }}"></button>
            </div>
            <div class="modal-body p-4">
                <!-- Meta Info Badges -->
                <div class="row g-3 mb-4">
                    <div class="col-md-6">
                        <div class="p-3 rounded-3 border" style="background: var(--la-surface-subtle);">
                            <div class="text-muted small mb-1 fw-bold"><i class="icon-bullseye text-primary me-1"></i>{{ trans('lavero-admin-wafu::wafu.inspection_targets') }}</div>
                            <div id="modalTargets" class="d-flex flex-wrap gap-1 mt-1"></div>
                        </div>
                    </div>
                    <div class="col-md-6">
                        <div class="p-3 rounded-3 border" style="background: var(--la-surface-subtle);">
                            <div class="text-muted small mb-1 fw-bold"><i class="icon-ban text-danger me-1"></i>{{ trans('lavero-admin-wafu::wafu.action_on_match') }}</div>
                            <div id="modalAction" class="fw-semibold mt-1"></div>
                        </div>
                    </div>
                </div>

                <!-- Signatures & Rules List -->
                <div class="mb-4">
                    <div class="d-flex align-items-center justify-content-between mb-2">
                        <h6 class="fw-bold mb-0 d-flex align-items-center">
                            <i class="icon-list-ul text-primary me-2"></i>
                            <span>{{ trans('lavero-admin-wafu::wafu.active_signatures') }}</span>
                            <span id="modalPatternCount" class="badge bg-secondary ms-2"></span>
                        </h6>
                    </div>

                    <!-- Search Filter -->
                    <div class="mb-3 position-relative" id="modalSearchWrap">
                        <input type="text" class="form-control form-control-sm ps-3" id="modalSearchInput" placeholder="{{ trans('lavero-admin-wafu::wafu.search_signatures') }}">
                    </div>

                    <!-- Patterns Container -->
                    <div id="modalPatternsList" class="rounded-3 border overflow-auto p-2 font-monospace small" style="max-height: 240px; background: var(--la-surface-subtle);">
                    </div>
                </div>

                <!-- Examples of Blocked Threats -->
                <div>
                    <h6 class="fw-bold mb-2 d-flex align-items-center">
                        <i class="icon-shield-virus text-warning me-2"></i>
                        <span>{{ trans('lavero-admin-wafu::wafu.examples_blocked') }}</span>
                    </h6>
                    <ul id="modalExamplesList" class="list-group list-group-flush border rounded-3 small">
                    </ul>
                </div>
            </div>
            <div class="modal-footer border-top py-2 px-4">
                <button type="button" class="btn btn-secondary px-4" data-bs-dismiss="modal">{{ trans('lavero-admin-wafu::wafu.close') }}</button>
            </div>
        </div>
    </div>
</div>

<style>
.wafu-module-card {
    border-radius: var(--la-radius-lg, 10px);
    background: var(--la-surface, #ffffff);
    border: 1px solid var(--la-border, #e2e8f0);
    transition: transform 0.15s ease, box-shadow 0.15s ease, border-color 0.15s ease;
}
.wafu-module-card:hover {
    border-color: var(--la-border-strong, #cbd5e1);
    box-shadow: var(--la-shadow-md, 0 6px 18px rgba(15, 23, 42, 0.06)) !important;
}
.wafu-mod-icon-wrapper {
    flex-shrink: 0;
}
.bg-danger-subtle { background-color: var(--la-danger-soft-bg, #fef2f2) !important; color: var(--la-danger-soft-text, #b91c1c) !important; }
.bg-warning-subtle { background-color: var(--la-warning-soft-bg, #fffbeb) !important; color: var(--la-warning-soft-text, #b45309) !important; }
.bg-info-subtle { background-color: var(--la-info-soft-bg, #f0f9ff) !important; color: var(--la-info-soft-text, #0369a1) !important; }
.bg-primary-subtle { background-color: var(--la-primary-soft-bg, #f7fee7) !important; color: var(--la-primary-soft-text, #3f6212) !important; }
.bg-secondary-subtle { background-color: var(--la-surface-subtle, #f1f5f9) !important; color: var(--la-text-secondary, #475569) !important; }

.wafu-pattern-row {
    padding: 0.35rem 0.6rem;
    border-radius: var(--la-radius-sm, 6px);
    margin-bottom: 2px;
    background: var(--la-surface, #ffffff);
    border: 1px solid var(--la-border, #e2e8f0);
    color: var(--la-text, #1e293b);
    display: flex;
    align-items: center;
    justify-content: space-between;
}
.wafu-pattern-row:hover {
    background: var(--la-surface-subtle, #f8fafc);
    border-color: var(--la-border-strong, #cbd5e1);
}
.wafu-copy-btn {
    opacity: 0.6;
    font-size: 0.75rem;
    padding: 2px 6px;
}
.wafu-pattern-row:hover .wafu-copy-btn {
    opacity: 1;
}

[data-bs-theme="dark"] .wafu-module-card,
body.dark-mode .wafu-module-card {
    background: var(--la-surface, #111724);
    border-color: var(--la-border, #1e293b);
}
[data-bs-theme="dark"] .wafu-pattern-row,
body.dark-mode .wafu-pattern-row {
    background: var(--la-surface-subtle, #172033);
    border-color: var(--la-border, #1e293b);
    color: var(--la-text-secondary, #cbd5e1);
}
</style>

<script>
(function() {
    var modulesData = @json($modulesData);
    var currentPatterns = [];

    document.querySelectorAll('.wafu-view-rules-btn').forEach(function(btn) {
        btn.addEventListener('click', function() {
            var modKey = this.getAttribute('data-module');
            var mod = modulesData[modKey];
            if (!mod) return;

            document.getElementById('wafuRulesModalLabel').textContent = mod.title;
            document.getElementById('modalModuleDesc').textContent = mod.description;

            var iconWrap = document.getElementById('modalModuleIconWrap');
            iconWrap.className = 'rounded-3 p-2 me-3 d-flex align-items-center justify-content-center bg-' + mod.color + '-subtle text-' + mod.color;
            var icon = document.getElementById('modalModuleIcon');
            icon.className = mod.icon;

            // Targets
            var targetsWrap = document.getElementById('modalTargets');
            targetsWrap.innerHTML = '';
            (mod.targets || []).forEach(function(t) {
                var span = document.createElement('span');
                span.className = 'badge bg-secondary-subtle text-secondary border px-2 py-1';
                span.textContent = t;
                targetsWrap.appendChild(span);
            });

            // Action
            document.getElementById('modalAction').textContent = mod.action;

            // Patterns count
            document.getElementById('modalPatternCount').textContent = mod.pattern_count;

            // Patterns list
            currentPatterns = mod.patterns || [];
            renderPatterns(currentPatterns);

            // Search input reset
            var searchInput = document.getElementById('modalSearchInput');
            searchInput.value = '';
            searchInput.oninput = function() {
                var q = this.value.toLowerCase().trim();
                if (!q) {
                    renderPatterns(currentPatterns);
                    return;
                }
                var filtered = currentPatterns.filter(function(p) {
                    return String(p).toLowerCase().indexOf(q) !== -1;
                });
                renderPatterns(filtered);
            };

            // Examples list
            var examplesWrap = document.getElementById('modalExamplesList');
            examplesWrap.innerHTML = '';
            (mod.examples || []).forEach(function(ex) {
                var li = document.createElement('li');
                li.className = 'list-group-item font-monospace py-2 px-3 border-0 border-bottom';
                li.style.background = 'var(--la-surface-subtle)';
                li.innerHTML = '<i class="icon-exclamation-triangle text-warning me-2"></i><code class="la-code">' + escapeHtml(ex) + '</code>';
                examplesWrap.appendChild(li);
            });

            var modalEl = document.getElementById('wafuRulesModal');
            if (typeof bootstrap !== 'undefined' && bootstrap.Modal) {
                var modal = bootstrap.Modal.getOrCreateInstance(modalEl);
                modal.show();
            } else if (window.$ && $.fn.modal) {
                $(modalEl).modal('show');
            }
        });
    });

    function renderPatterns(patterns) {
        var container = document.getElementById('modalPatternsList');
        container.innerHTML = '';
        if (!patterns || patterns.length === 0) {
            container.innerHTML = '<div class="text-center text-muted py-3">{{ trans('lavero-admin-wafu::wafu.no_signatures_found') }}</div>';
            return;
        }

        patterns.forEach(function(p) {
            var row = document.createElement('div');
            row.className = 'wafu-pattern-row';

            var code = document.createElement('code');
            code.className = 'text-break me-2';
            code.textContent = p;

            var copyBtn = document.createElement('button');
            copyBtn.type = 'button';
            copyBtn.className = 'btn btn-xs btn-outline-secondary wafu-copy-btn ms-auto flex-shrink-0';
            copyBtn.innerHTML = '<i class="icon-copy"></i>';
            copyBtn.title = '{{ trans("lavero-admin-wafu::wafu.copy_pattern") }}';
            copyBtn.onclick = function() {
                if (navigator.clipboard) {
                    navigator.clipboard.writeText(p).then(function() {
                        copyBtn.innerHTML = '<i class="icon-check text-success"></i>';
                        setTimeout(function() { copyBtn.innerHTML = '<i class="icon-copy"></i>'; }, 1500);
                    });
                }
            };

            row.appendChild(code);
            row.appendChild(copyBtn);
            container.appendChild(row);
        });
    }

    function escapeHtml(text) {
        var div = document.createElement('div');
        div.textContent = text;
        return div.innerHTML;
    }
})();
</script>
