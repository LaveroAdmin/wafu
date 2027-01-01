<?php

namespace LaveroAdmin\Admin\Wafu;

use Illuminate\Routing\Router;
use Illuminate\Support\Facades\Cache;
use LaveroAdmin\Admin\Admin;

trait BootExtension
{
    public static function boot()
    {
        static::registerRoutes();
        static::ensureJournalMenu();
        static::ensureCenterMenu();

        Admin::extend('wafu', __CLASS__);
    }

    protected static function registerRoutes()
    {
        parent::routes(function (Router $router) {
            $router->get('wafu/center', 'LaveroAdmin\Admin\Wafu\Controllers\WafuSecurityCenterController@index')->name('wafu.center');
            $router->post('wafu/center/analyze', 'LaveroAdmin\Admin\Wafu\Controllers\WafuSecurityCenterController@analyze')->name('wafu.center.analyze');
            $router->post('wafu/center/predictive/toggle', 'LaveroAdmin\Admin\Wafu\Controllers\WafuSecurityCenterController@togglePredictive')->name('wafu.center.predictive.toggle');
            $router->post('wafu/center/suggestions/apply-safe', 'LaveroAdmin\Admin\Wafu\Controllers\WafuSecurityCenterController@applySafeSuggestions')->name('wafu.center.suggestions.apply_safe');
            $router->post('wafu/center/suggestions/{id}/apply', 'LaveroAdmin\Admin\Wafu\Controllers\WafuSecurityCenterController@applySuggestion')->name('wafu.center.suggestion.apply');
            $router->post('wafu/center/suggestions/{id}/dismiss', 'LaveroAdmin\Admin\Wafu\Controllers\WafuSecurityCenterController@dismissSuggestion')->name('wafu.center.suggestion.dismiss');
            $router->post('wafu/center/suggestions/{id}/status', 'LaveroAdmin\Admin\Wafu\Controllers\WafuSecurityCenterController@updateSuggestionStatus')->name('wafu.center.suggestion.status');
            $router->post('wafu/center/suggestions/{id}/revert', 'LaveroAdmin\Admin\Wafu\Controllers\WafuSecurityCenterController@revertSuggestion')->name('wafu.center.suggestion.revert');
            $router->post('wafu/center/dry-run', 'LaveroAdmin\Admin\Wafu\Controllers\WafuSecurityCenterController@dryRun')->name('wafu.center.dry_run');
            $router->post('wafu/center/rules', 'LaveroAdmin\Admin\Wafu\Controllers\WafuSecurityCenterController@storeCustomRule')->name('wafu.center.rules.store');
            $router->post('wafu/center/rules/update', 'LaveroAdmin\Admin\Wafu\Controllers\WafuSecurityCenterController@updateCustomRule')->name('wafu.center.rules.update');
            $router->post('wafu/center/rules/delete', 'LaveroAdmin\Admin\Wafu\Controllers\WafuSecurityCenterController@deleteCustomRule')->name('wafu.center.rules.delete');
            $router->post('wafu/center/builtin/override', 'LaveroAdmin\Admin\Wafu\Controllers\WafuSecurityCenterController@saveBuiltinOverride')->name('wafu.center.builtin.override');
            $router->post('wafu/center/builtin/reset', 'LaveroAdmin\Admin\Wafu\Controllers\WafuSecurityCenterController@resetBuiltinOverrides')->name('wafu.center.builtin.reset');
            $router->post('wafu/center/modules/config', 'LaveroAdmin\Admin\Wafu\Controllers\WafuSecurityCenterController@saveModuleRuleConfig')->name('wafu.center.module.config');
            $router->post('wafu/center/remote/refresh', 'LaveroAdmin\Admin\Wafu\Controllers\WafuSecurityCenterController@refreshRemoteRules')->name('wafu.center.remote.refresh');
            $router->post('wafu/center/subnet/block', 'LaveroAdmin\Admin\Wafu\Controllers\WafuSecurityCenterController@blockSubnet')->name('wafu.center.subnet.block');
            $router->resource('wafu/events', 'LaveroAdmin\Admin\Wafu\Controllers\WafuEventController', ['as' => 'wafu']);
            $router->resource('wafu/journal', 'LaveroAdmin\Admin\Wafu\Controllers\WafuJournalController', ['as' => 'wafu']);
            $router->post('wafu/blocks/{id}/reason', 'LaveroAdmin\Admin\Wafu\Controllers\WafuBlockController@updateReason')->name('wafu.blocks.reason');
            $router->resource('wafu/blocks', 'LaveroAdmin\Admin\Wafu\Controllers\WafuBlockController', ['as' => 'wafu']);
            $router->get('wafu/settings', 'LaveroAdmin\Admin\Wafu\Controllers\WafuSettingsController@index')->name('wafu.settings');
            $router->post('wafu/settings', 'LaveroAdmin\Admin\Wafu\Controllers\WafuSettingsController@save')->name('wafu.settings.save');
            $router->post('wafu/ip/toggle', 'LaveroAdmin\Admin\Wafu\Controllers\WafuIpActionController@toggle')->name('wafu.ip.toggle');
            $router->post('wafu/event/whitelist-ip', 'LaveroAdmin\Admin\Wafu\Controllers\WafuIpActionController@whitelistIp')->name('wafu.event.whitelist_ip');
            $router->post('wafu/event/exclude-route', 'LaveroAdmin\Admin\Wafu\Controllers\WafuIpActionController@excludeRoute')->name('wafu.event.exclude_route');
        });
    }

    public static function import()
    {
        parent::createMenu('WAF Firewall', 'wafu', 'icon-shield-alt', 0, [
            [
                'title' => 'Security Center',
                'path'  => 'wafu/center',
                'uri'   => 'wafu/center',
                'icon'  => 'icon-chart-line',
            ],
            [
                'title' => 'Security Events',
                'path'  => 'wafu/events',
                'uri'   => 'wafu/events',
                'icon'  => 'icon-list',
            ],
            [
                'title' => 'Attacker Journal',
                'path'  => 'wafu/journal',
                'uri'   => 'wafu/journal',
                'icon'  => 'icon-book',
            ],
            [
                'title' => 'Blocked IPs',
                'path'  => 'wafu/blocks',
                'uri'   => 'wafu/blocks',
                'icon'  => 'icon-ban',
            ],
            [
                'title' => 'WAF Settings',
                'path'  => 'wafu/settings',
                'uri'   => 'wafu/settings',
                'icon'  => 'icon-cogs',
            ],
        ]);

        parent::createPermission('WAF Firewall', 'ext.wafu', 'wafu*');
        static::ensureJournalMenu();
        static::ensureCenterMenu();
    }

    /**
     * Parent menu import returns early when the firewall menu already exists,
     * so the journal item is added on its own for existing installs.
     */
    protected static function ensureJournalMenu(): void
    {
        try {
            if (Cache::get('wafu_menu_journal_ready') === true) {
                return;
            }

            $menuModel = config('admin.database.menu_model');
            if (!is_string($menuModel) || !class_exists($menuModel)) {
                return;
            }

            $parent = $menuModel::query()->where('uri', 'wafu')->first();
            if (!$parent) {
                return;
            }

            $exists = $menuModel::query()
                ->where('parent_id', $parent->getKey())
                ->where('uri', 'wafu/journal')
                ->exists();

            if (!$exists) {
                $menuModel::query()->create([
                    'parent_id' => $parent->getKey(),
                    'order'     => ((int) $menuModel::query()->max('order')) + 1,
                    'title'     => 'Attacker Journal',
                    'icon'      => 'icon-book',
                    'uri'       => 'wafu/journal',
                ]);
            }

            Cache::forever('wafu_menu_journal_ready', true);
        } catch (\Throwable) {
        }
    }

    /**
     * Add the Security Center menu item for existing installs.
     *
     * @return void
     */
    protected static function ensureCenterMenu(): void
    {
        try {
            if (Cache::get('wafu_menu_center_ready') === true) {
                return;
            }

            $menuModel = config('admin.database.menu_model');
            if (!is_string($menuModel) || !class_exists($menuModel)) {
                return;
            }

            $parent = $menuModel::query()->where('uri', 'wafu')->first();
            if (!$parent) {
                return;
            }

            $exists = $menuModel::query()
                ->where('parent_id', $parent->getKey())
                ->where('uri', 'wafu/center')
                ->exists();

            if (!$exists) {
                $menuModel::query()->create([
                    'parent_id' => $parent->getKey(),
                    'order'     => 0,
                    'title'     => 'Security Center',
                    'icon'      => 'icon-chart-line',
                    'uri'       => 'wafu/center',
                ]);
            }

            Cache::forever('wafu_menu_center_ready', true);
        } catch (\Throwable) {
        }
    }
}
