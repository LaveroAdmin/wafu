<?php

namespace LaveroAdmin\Admin\Wafu\Models;

use Illuminate\Database\Eloquent\Model;

class WafuJournal extends Model
{
    protected $table = 'wafu_journals';

    protected $fillable = [
        'ip',
        'method',
        'uri',
        'phase',
        'watch',
        'decision',
        'reason',
        'status_code',
        'user_agent',
        'headers',
        'query',
        'body',
        'cookies',
        'match',
        'created_at',
        'updated_at',
    ];

    protected $casts = [
        'headers'     => 'array',
        'query'       => 'array',
        'body'        => 'array',
        'cookies'     => 'array',
        'match'       => 'array',
        'status_code' => 'integer',
    ];

    public function __construct(array $attributes = [])
    {
        parent::__construct($attributes);

        $connection = config('admin.database.connection') ?: config('database.default');
        $this->setConnection($connection);
        $this->setTable(config('admin.extensions.wafu.journals_table', 'wafu_journals'));
    }
}
