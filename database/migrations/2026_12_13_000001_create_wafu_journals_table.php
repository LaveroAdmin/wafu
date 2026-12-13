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

        if (Schema::connection($connection)->hasTable('wafu_journals')) {
            return;
        }

        Schema::connection($connection)->create('wafu_journals', function (Blueprint $table) {
            $table->id();
            $table->string('ip', 45);
            $table->string('method', 10);
            $table->text('uri');
            $table->string('phase', 16)->default('request');
            $table->string('watch', 16)->default('follow');
            $table->string('decision', 16)->default('allow');
            $table->string('reason', 255)->nullable();
            $table->unsignedSmallInteger('status_code')->nullable();
            $table->text('user_agent')->nullable();
            $table->longText('headers')->nullable();
            $table->longText('query')->nullable();
            $table->longText('body')->nullable();
            $table->longText('cookies')->nullable();
            $table->longText('match')->nullable();
            $table->timestamps();

            $table->index('ip');
            $table->index('watch');
            $table->index('decision');
            $table->index('created_at');
            $table->index(['ip', 'created_at']);
        });
    }

    public function down(): void
    {
        $connection = $this->getConnection();
        Schema::connection($connection)->dropIfExists('wafu_journals');
    }
};
