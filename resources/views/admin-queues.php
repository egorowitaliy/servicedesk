<section class="welcome sd-dashboard sd-admin-users">
    <h1><?= e($pageTitle) ?></h1>
    <?php require APP_ROOT.'/resources/views/admin-nav.php'; ?>
    <?php if ($data['saved']): ?><p role="status" class="sd-status"><?= e($t('queue.saved')) ?></p><?php endif; ?>
    <?php if ($data['error'] !== ''): ?><div class="sd-notice sd-notice-error" role="alert"><?= e($t($data['error'])) ?></div><?php endif; ?>
    <div class="sd-table-scroll"><table class="sd-admin-table">
        <thead><tr><th>ID</th><th><?= e($t('queue.name')) ?></th><th><?= e($t('queue.order')) ?></th><th><?= e($t('queue.operators')) ?></th><th><?= e($t('admin.users.status')) ?></th></tr></thead>
        <tbody><?php foreach ($data['rows'] as $row): ?>
            <tr><td><?= (int)$row['id'] ?></td><td><a href="/admin/queues?id=<?= (int)$row['id'] ?>"><?= e($row['name']) ?></a></td><td><?= (int)$row['sort_order'] ?></td><td><?= (int)$row['operator_count'] ?><?php if ((int)$row['operator_count'] === 0 && (int)$row['is_active'] === 1): ?><span class="sd-queue-warning"><?= e($t('queue.no_operators')) ?></span><?php endif; ?></td><td><?= e($t((int)$row['is_active'] === 1 ? 'admin.users.active' : 'admin.users.inactive')) ?></td></tr>
        <?php endforeach; ?>
        <?php if ($data['rows'] === []): ?><tr><td colspan="5"><?= e($t('queue.empty')) ?></td></tr><?php endif; ?>
        </tbody>
    </table></div>
    <?php foreach ($data['selected'] === null ? ['create'] : ['edit','create'] as $op):
        $editing = $op === 'edit'; $row = $editing ? $data['selected'] : ['name'=>'','description'=>'','sort_order'=>0,'is_active'=>1]; $prefix = 'queue-'.$op.'-'; ?>
        <details class="sd-admin-section" data-action-modal data-dialog-size="wide"<?= ($editing && (!$data['saved'] || $data['error'] !== '')) || ($data['selected'] === null && $data['error'] !== '') ? ' open' : '' ?>>
            <summary><?= e($t('queue.'.$op)) ?><?= $editing ? ' — '.e($row['name']) : '' ?></summary>
            <form class="sd-form" method="post" action="/admin/queues<?= $editing ? '?id='.(int)$row['id'] : '' ?>">
                <input type="hidden" name="_csrf" value="<?= e($data['csrf']) ?>">
                <input type="hidden" name="operation" value="<?= e($op) ?>">
                <?php if ($editing): ?><input type="hidden" name="id" value="<?= (int)$row['id'] ?>"><input type="hidden" name="revision" value="<?= (int)$row['revision'] ?>"><?php endif; ?>
                <div class="sd-field"><label for="<?= e($prefix) ?>name"><?= e($t('queue.name')) ?></label><input id="<?= e($prefix) ?>name" name="name" required maxlength="120" value="<?= e($row['name']) ?>"></div>
                <div class="sd-field"><label for="<?= e($prefix) ?>order"><?= e($t('queue.order')) ?></label><input id="<?= e($prefix) ?>order" name="sort_order" type="number" min="0" max="999999" required value="<?= (int)$row['sort_order'] ?>"></div>
                <div class="sd-field sd-span-all"><label for="<?= e($prefix) ?>description"><?= e($t('queue.description')) ?></label><textarea id="<?= e($prefix) ?>description" name="description" rows="3" maxlength="2000"><?= e($row['description']) ?></textarea></div>
                <div class="sd-field"><label for="<?= e($prefix) ?>active"><?= e($t('admin.users.status')) ?></label><select id="<?= e($prefix) ?>active" name="is_active"><option value="1"<?= (int)$row['is_active'] === 1 ? ' selected' : '' ?>><?= e($t('admin.users.active')) ?></option><option value="0"<?= (int)$row['is_active'] === 0 ? ' selected' : '' ?>><?= e($t('admin.users.inactive')) ?></option></select></div>
                <div class="sd-field"><label for="<?= e($prefix) ?>password"><?= e($t('admin.users.own_password')) ?></label><input id="<?= e($prefix) ?>password" name="admin_password" type="password" autocomplete="current-password" required maxlength="<?= (int)$data['max_bytes'] ?>"></div>
                <fieldset class="sd-operator-list sd-span-all"><legend><?= e($t('queue.operators')) ?></legend>
                    <?php if ($data['operators'] === []): ?><p><?= e($t('queue.no_eligible')) ?></p><?php endif; ?>
                    <div class="sd-check-grid"><?php foreach ($data['operators'] as $operator): ?>
                        <label><input type="checkbox" name="operators[]" value="<?= (int)$operator['id'] ?>"<?= $editing && in_array((int)$operator['id'], $data['members'], true) ? ' checked' : '' ?>> <span><?= e($operator['full_name']) ?> (<?= e($operator['login']) ?>)</span></label>
                    <?php endforeach; ?></div>
                </fieldset>
                <p><?= e($t('queue.deactivate_note')) ?></p>
                <button class="sd-button" type="submit"><?= e($t($editing ? 'profile.save' : 'queue.create')) ?></button>
            </form>
        </details>
    <?php endforeach; ?>
</section>
