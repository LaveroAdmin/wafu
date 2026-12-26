<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        $connection = config('admin.database.connection') ?: config('database.default');
        $tableName = config('admin.extensions.wafu.events_table', 'wafu_events');
        $schema = Schema::connection($connection);

        if (!$schema->hasTable($tableName)) {
            return;
        }

        $schema->table($tableName, function (Blueprint $table) {
            try {
                $table->index(['ip', 'created_at'], 'wafu_events_ip_created_at_index');
            } catch (\Throwable) {
                // Index already exists.
            }
        });
    }

    public function down(): void
    {
        $connection = config('admin.database.connection') ?: config('database.default');
        $tableName = config('admin.extensions.wafu.events_table', 'wafu_events');
        $schema = Schema::connection($connection);

        if (!$schema->hasTable($tableName)) {
            return;
        }

        $schema->table($tableName, function (Blueprint $table) {
            try {
                $table->dropIndex('wafu_events_ip_created_at_index');
            } catch (\Throwable) {
            }
        });
    }
};
