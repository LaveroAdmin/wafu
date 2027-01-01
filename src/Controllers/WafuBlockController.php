<?php

namespace LaveroAdmin\Admin\Wafu\Controllers;

use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Routing\Controller;
use LaveroAdmin\Admin\Facades\Admin;
use LaveroAdmin\Admin\Form;
use LaveroAdmin\Admin\Grid;
use LaveroAdmin\Admin\Layout\Content;
use LaveroAdmin\Admin\Wafu\Models\WafuBlock;
use LaveroAdmin\Admin\Wafu\Services\WafuRuleSuggestionService;
use LaveroAdmin\Admin\Wafu\Services\WafuService;
use LaveroAdmin\Admin\Wafu\Services\WafuThreatIntelService;

class WafuBlockController extends Controller
{
    public function index(): Content
    {
        return Admin::content(function (Content $content) {
            $content->title(trans('lavero-admin-wafu::wafu.blocks_title'));
            $content->description(trans('lavero-admin-wafu::wafu.blocks_desc'));

            $grid = new Grid(new WafuBlock());
            $grid->model()->orderBy('id', 'desc');

            $grid->column('id', __('admin.id'))->sortable();
            $grid->column('ip', trans('lavero-admin-wafu::wafu.ip_cidr'))->display(function ($ip) {
                $url = admin_url('wafu/blocks/' . $this->id);
                $typeBadge = str_contains((string) $ip, '/')
                    ? ' <span class="la-badge la-badge--info ms-1">CIDR</span>'
                    : '';

                return '<a href="' . e($url) . '" class="text-decoration-none"><code class="la-code">' . e((string) $ip) . '</code></a>' . $typeBadge;
            })->sortable();

            $grid->column('reason', trans('lavero-admin-wafu::wafu.reason'))->limit(50);

            $states = [
                'on'  => ['value' => 1, 'text' => strtoupper(trans('lavero-admin-wafu::wafu.blocked')), 'color' => 'danger'],
                'off' => ['value' => 0, 'text' => strtoupper(trans('lavero-admin-wafu::wafu.unblocked')), 'color' => 'success'],
            ];
            $grid->column('is_blocked', trans('lavero-admin-wafu::wafu.block_status'))->switch($states);

            $grid->column('blocked_at', trans('lavero-admin-wafu::wafu.blocked_at'))->sortable();
            $grid->column('unblocked_at', trans('lavero-admin-wafu::wafu.unblocked_at'))->sortable();
            $grid->column('created_at', trans('lavero-admin-wafu::wafu.time'))->sortable();

            $grid->filter(function (Grid\Filter $filter) {
                $filter->disableIdFilter();
                $filter->equal('ip', trans('lavero-admin-wafu::wafu.ip'));
                $filter->like('reason', trans('lavero-admin-wafu::wafu.reason'));
                $filter->equal('is_blocked', trans('lavero-admin-wafu::wafu.block_status'))->select([
                    1 => trans('lavero-admin-wafu::wafu.blocked'),
                    0 => trans('lavero-admin-wafu::wafu.unblocked'),
                ]);
            });

            $content->body($grid);
        });
    }

    /**
     * Render the detailed attacker dossier for a blocked IP or CIDR rule.
     *
     * @param mixed $id Block rule identifier.
     *
     * @return Content
     */
    public function show(mixed $id): Content
    {
        return Admin::content(function (Content $content) use ($id) {
            $block = WafuBlock::findOrFail($id);
            $dossier = WafuThreatIntelService::getBlockDossier($block);
            $suggestions = WafuRuleSuggestionService::generateSuggestionsForIp((string) $block->ip, $dossier);
            $isWhitelisted = !$dossier['is_cidr'] && WafuService::isIpWhitelisted((string) $block->ip);
            $moduleLabels = [
                'sql_injection'    => trans('lavero-admin-wafu::wafu.mod_sqli'),
                'xss'              => trans('lavero-admin-wafu::wafu.mod_xss'),
                'rce'              => trans('lavero-admin-wafu::wafu.mod_rce'),
                'lfi'              => trans('lavero-admin-wafu::wafu.mod_lfi'),
                'path_traversal'   => trans('lavero-admin-wafu::wafu.mod_traversal'),
                'bad_bots'         => trans('lavero-admin-wafu::wafu.mod_bad_bots'),
                'ip_blocklist'     => trans('lavero-admin-wafu::wafu.mod_ip_blocklist'),
                'rate_limit'       => trans('lavero-admin-wafu::wafu.mod_rate_limit'),
                'not_found_abuse'  => trans('lavero-admin-wafu::wafu.mod_not_found_abuse'),
                'method_allowlist' => trans('lavero-admin-wafu::wafu.mod_method_allowlist'),
                'uri_rules'        => trans('lavero-admin-wafu::wafu.mod_uri_rules'),
                'access_log'       => trans('lavero-admin-wafu::wafu.journal_title'),
            ];

            $content->title(trans('lavero-admin-wafu::wafu.block_dossier_title'));
            $content->description((string) $block->ip);

            $html = view('lavero-admin-wafu::blocks.show', compact('block', 'dossier', 'suggestions', 'isWhitelisted', 'moduleLabels'))->render();
            $content->body($html);
        });
    }

    /**
     * Update the investigation reason note for a block rule inline from the dossier.
     *
     * @param Request $request Current HTTP request.
     * @param mixed   $id      Block rule identifier.
     *
     * @return RedirectResponse
     */
    public function updateReason(Request $request, mixed $id): RedirectResponse
    {
        $block = WafuBlock::findOrFail($id);
        $reason = mb_substr(trim((string) $request->input('reason', '')), 0, 255);
        $block->update(['reason' => $reason !== '' ? $reason : null]);

        admin_toastr(trans('lavero-admin-wafu::wafu.reason_updated_msg'), 'success');

        return back();
    }

    public function create(): Content
    {
        return Admin::content(function (Content $content) {
            $content->title(trans('lavero-admin-wafu::wafu.block_ip'));
            $content->description(trans('lavero-admin-wafu::wafu.block_ip_desc'));

            $content->body($this->form());
        });
    }

    public function edit(mixed $id): Content
    {
        return Admin::content(function (Content $content) use ($id) {
            $content->title(trans('lavero-admin-wafu::wafu.edit_block_rule'));
            $content->description(trans('lavero-admin-wafu::wafu.rule_number', ['id' => $id]));

            $content->body($this->form()->edit($id));
        });
    }

    protected function form(): Form
    {
        $form = new Form(new WafuBlock());

        $form->text('ip', trans('lavero-admin-wafu::wafu.ip_cidr'))
            ->rules('required|string|max:45')
            ->help('Example: 192.168.1.100 or 10.0.0.0/8');

        $form->text('reason', trans('lavero-admin-wafu::wafu.reason_for_block'))
            ->rules('nullable|string|max:255')
            ->default('Manual block via LaveroAdmin');

        $states = [
            'on'  => ['value' => 1, 'text' => strtoupper(trans('lavero-admin-wafu::wafu.blocked')), 'color' => 'danger'],
            'off' => ['value' => 0, 'text' => strtoupper(trans('lavero-admin-wafu::wafu.unblocked')), 'color' => 'success'],
        ];
        $form->switch('is_blocked', trans('lavero-admin-wafu::wafu.block_status'))->states($states)->default(1);

        $form->saving(function (Form $form) {
            $raw = $form->is_blocked;
            $isBlocked = is_bool($raw)
                ? $raw
                : !in_array(strtolower(trim((string) $raw)), ['0', 'off', 'false', 'no', ''], true);

            if ($isBlocked) {
                $form->model()->blocked_at = $form->model()->blocked_at ?: now();
                $form->model()->unblocked_at = null;
            } else {
                $form->model()->unblocked_at = now();
            }
        });

        return $form;
    }

    public function store()
    {
        return $this->form()->store();
    }

    public function update(mixed $id)
    {
        return $this->form()->update($id);
    }

    public function destroy(mixed $id)
    {
        return $this->form()->destroy($id);
    }
}
