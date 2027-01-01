<?php

namespace LaveroAdmin\Admin\Wafu;

use Illuminate\Support\ServiceProvider;
use LaveroAdmin\Admin\Wafu\Console\AnalyzeWafuCommand;
use LaveroAdmin\Admin\Wafu\Middleware\WafuFirewallMiddleware;

class WafuServiceProvider extends ServiceProvider
{
    /**
     * Bootstrap the WAFU extension services.
     *
     * @return void
     */
    public function boot(): void
    {
        $this->loadUnpublishedMigrations(__DIR__ . '/../database/migrations');
        $this->loadViewsFrom(__DIR__ . '/../resources/views', 'lavero-admin-wafu');
        $this->loadTranslationsFrom(__DIR__ . '/../resources/lang', 'lavero-admin-wafu');

        $this->registerPublishing();

        Wafu::boot();

        if ($this->app->runningInConsole()) {
            $this->commands([
                AnalyzeWafuCommand::class,
            ]);
        }

        if ($this->app->bound('router')) {
            $this->app['router']->aliasMiddleware('wafu.firewall', WafuFirewallMiddleware::class);
        }
    }

    /**
     * Register publishable resources for safe customization.
     *
     * @return void
     */
    protected function registerPublishing(): void
    {
        $langPath = function_exists('lang_path')
            ? lang_path('vendor/lavero-admin-wafu')
            : resource_path('lang/vendor/lavero-admin-wafu');

        $this->publishes([
            __DIR__ . '/../resources/views' => resource_path('views/vendor/lavero-admin-wafu'),
        ], 'lavero-admin-wafu-views');

        $this->publishes([
            __DIR__ . '/../resources/lang' => $langPath,
        ], 'lavero-admin-wafu-lang');

        $this->publishes([
            __DIR__ . '/../database/migrations' => database_path('migrations'),
        ], 'lavero-admin-wafu-migrations');
    }

    /**
     * Register package migrations that have not been published to the application.
     *
     * @param string $directory Absolute path to the package migrations directory.
     *
     * @return void
     */
    protected function loadUnpublishedMigrations(string $directory): void
    {
        $this->callAfterResolving('migrator', static function ($migrator) use ($directory): void {
            foreach (glob($directory . '/*.php') ?: [] as $file) {
                if (!file_exists(database_path('migrations/' . basename($file)))) {
                    $migrator->path($file);
                }
            }
        });
    }

    /**
     * Register WAFU extension bindings.
     *
     * @return void
     */
    public function register(): void
    {
        // Service bindings if needed
    }
}
