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

        Admin::extend('wafu', __CLASS__);
    }

    protected static function registerRoutes()
    {
        parent::routes(function (Router $router) {
            $router->resource('wafu/events', 'LaveroAdmin\Admin\Wafu\Controllers\WafuEventController', ['as' => 'wafu']);
            $router->resource('wafu/journal', 'LaveroAdmin\Admin\Wafu\Controllers\WafuJournalController', ['as' => 'wafu']);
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
}
