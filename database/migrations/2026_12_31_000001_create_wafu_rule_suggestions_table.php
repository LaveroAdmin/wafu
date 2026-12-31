<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration {
    public function getConnection()
    {
        return config('admin.database.connection') ?: config('database.default');
    }

    public function up(): void
    {
        $connection = $this->getConnection();
        $tableName = config('admin.extensions.wafu.rule_suggestions_table', 'wafu_rule_suggestions');

        if (Schema::connection($connection)->hasTable($tableName)) {
            return;
        }

        Schema::connection($connection)->create($tableName, function (Blueprint $table) {
            $table->id();
            $table->string('fingerprint', 64)->unique();
            $table->string('type', 40)->index();
            $table->string('module', 50)->nullable()->index();
            $table->string('severity', 20)->default('medium')->index();
            $table->unsignedTinyInteger('confidence')->default(50);
            $table->string('status', 20)->default('pending')->index();
            $table->string('title', 255);
            $table->text('rationale')->nullable();
            $table->string('target_key', 120)->nullable();
            $table->text('rule_value');
            $table->unsignedInteger('evidence_count')->default(0);
            $table->longText('evidence')->nullable();
            $table->timestamp('applied_at')->nullable();
            $table->unsignedBigInteger('applied_by')->nullable();
            $table->timestamp('dismissed_at')->nullable();
            $table->timestamps();

            $table->index(['status', 'severity']);
            $table->index(['type', 'status']);
        });
    }

    public function down(): void
    {
        $connection = $this->getConnection();
        $tableName = config('admin.extensions.wafu.rule_suggestions_table', 'wafu_rule_suggestions');
        Schema::connection($connection)->dropIfExists($tableName);
    }
};
