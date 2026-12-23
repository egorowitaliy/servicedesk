<section class="welcome sd-dashboard sd-admin-users">
    <h1><?= e($pageTitle) ?></h1>
    <?php require APP_ROOT.'/resources/views/admin-nav.php'; ?>
    <?php if ($data['saved'] && $data['selected'] === null): ?><p role="status"><?= e($t('admin.users.saved')) ?></p><?php endif; ?>
    <?php if ($data['error'] !== '' && $data['selected'] === null): ?><div class="sd-notice sd-notice-error" role="alert"><?= e($t($data['error'])) ?></div><?php endif; ?>
    <p><?= e($t('admin.users.total')) ?>: <?= (int)$data['total'] ?></p>
    <div class="sd-table-scroll"><table class="sd-admin-table">
        <thead><tr><th>ID</th><th><?= e($t('dashboard.login')) ?></th><th><?= e($t('profile.full_name')) ?></th><th><?= e($t('dashboard.role')) ?></th><th><?= e($t('admin.users.status')) ?></th></tr></thead>
        <tbody><?php foreach ($data['rows'] as $row): ?>
            <tr><td><?= (int)$row['id'] ?></td><td><a data-user-link="<?= (int)$row['id'] ?>" href="/admin/users?id=<?= (int)$row['id'] ?>&amp;page=<?= (int)$data['page'] ?>"><?= e($row['directory_login']??$row['login']) ?></a></td><td><?= e($row['full_name']) ?></td><td><?= e($t('role.'.$row['role'])) ?></td><td><?= e($t((int)$row['is_active'] === 1 ? 'admin.users.active' : 'admin.users.inactive')) ?><?= (int)$row['must_change_password'] === 1 ? ' · '.e($t('admin.users.temporary')) : '' ?></td></tr>
        <?php endforeach; ?></tbody>
    </table></div>
    <nav class="sd-security-nav">
        <?php if ($data['page'] > 1): ?><a class="sd-button sd-button-secondary" href="/admin/users?page=<?= $data['page'] - 1 ?>"><?= e($t('admin.users.prev')) ?></a> <?php endif; ?>
        <?= (int)$data['page'] ?> / <?= (int)$data['pages'] ?>
        <?php if ($data['page'] < $data['pages']): ?> <a class="sd-button sd-button-secondary" href="/admin/users?page=<?= $data['page'] + 1 ?>"><?= e($t('admin.users.next')) ?></a><?php endif; ?>
    </nav>
    <?php $roles = ['user', 'operator', 'admin']; $selected = $data['selected']; ?>
    <?php if ($selected !== null): ?>
        <section data-user-card="<?= (int)$selected['id'] ?>" data-user-login="<?= e($selected['directory_login']??$selected['login']) ?>" data-user-auth="<?= !empty($selected['directory_login']) ? 'ad' : 'local' ?>" data-user-page="<?= (int)$data['page'] ?>" data-user-error="<?= $data['error'] !== '' ? '1' : '0' ?>">
        <?php if ($data['saved']): ?><p role="status"><?= e($t('admin.users.saved')) ?></p><?php endif; ?>
        <?php if ($data['error'] !== ''): ?><div class="sd-notice sd-notice-error" role="alert"><?= e($t($data['error'])) ?></div><?php endif; ?>
        <div class="sd-user-detail"><div class="sd-workspace-identity"><h2><?= e($selected['full_name']) ?></h2><span>Логин: <?= e($selected['directory_login']??$selected['login']) ?> · <?= e($t('role.'.$selected['role'])) ?> · <?= e($t((int)$selected['is_active']===1?'admin.users.active':'admin.users.inactive')) ?></span></div>
        <dl class="sd-info-grid">
            <?php foreach (\ServiceDesk\Services\ProfileService::CONTACT_LIMITS as $field => $limit): ?><div><dt><?= e($t('profile.'.$field)) ?></dt><dd><?= e($selected[$field] !== '' && $selected[$field] !== null ? $selected[$field] : '—') ?></dd></div><?php endforeach; ?>
            <div><dt><?= e($t('admin.users.last_login')) ?></dt><dd><?= $selected['last_login_at'] === null ? '—' : e(date('d.m.Y H:i:s', (int)$selected['last_login_at'])) ?></dd></div>
        </dl></div>
        <p><?= e($t(!empty($selected['directory_login']) ? 'admin.users.ad_change_notice' : 'admin.users.change_notice')) ?></p>
        <?php foreach (['profile', 'role', (int)$selected['is_active'] === 1 ? 'deactivate' : 'activate', 'reset', 'revoke'] as $op): ?>
        <?php if ($op === 'reset' && !empty($selected['directory_login'])): ?>
        <span class="sd-disabled-action" data-user-disabled-reset tabindex="0" title="<?= e($t('admin.users.ad_reset_tooltip')) ?>" aria-label="<?= e($t('admin.users.op.reset').' — '.$t('admin.users.ad_reset_tooltip')) ?>">
            <button type="button" class="sd-button sd-button-secondary" disabled><?= e($t('admin.users.op.reset')) ?></button>
        </span>
        <?php continue; endif; ?>
        <details class="sd-admin-section" data-user-operation="<?= e($op) ?>"<?= $data['error'] !== '' ? ' open' : '' ?>>
            <summary><?= e($t('admin.users.op.'.$op)) ?></summary>
            <form class="sd-form" action="/admin/users?page=<?= (int)$data['page'] ?>" method="post">
                <input type="hidden" name="_csrf" value="<?= e($data['csrf']) ?>">
                <input type="hidden" name="operation" value="<?= e($op) ?>">
                <input type="hidden" name="target_id" value="<?= (int)$selected['id'] ?>">
                <input type="hidden" name="target_version" value="<?= (int)$selected['auth_version'] ?>">
                <?php if ($op === 'profile'): ?>
                    <input type="hidden" name="profile_stamp" value="<?= e(\ServiceDesk\Repositories\UserRepository::profileStamp($selected, false)) ?>">
                    <div class="sd-field sd-span-all"><label for="edit-full-name"><?= e($t('profile.full_name')) ?></label><input id="edit-full-name" name="full_name" type="text" maxlength="<?= \ServiceDesk\Services\ProfileService::NAME_LIMIT ?>" required value="<?= e($selected['full_name']) ?>"></div>
                    <?php foreach (\ServiceDesk\Services\ProfileService::CONTACT_LIMITS as $field => $limit): ?>
                    <div class="sd-field"><label for="edit-<?= e($field) ?>"><?= e($t('profile.'.$field)) ?></label><input id="edit-<?= e($field) ?>" name="<?= e($field) ?>" type="<?= $field === 'email' ? 'email' : ($field === 'phone' ? 'tel' : 'text') ?>" maxlength="<?= (int)$limit ?>" value="<?= e($selected[$field]) ?>"></div>
                    <?php endforeach; ?>
                <?php elseif ($op === 'role'): ?>
                    <div class="sd-field"><label for="selected-role"><?= e($t('dashboard.role')) ?></label><select id="selected-role" name="role"><?php foreach ($roles as $role): ?><option value="<?= e($role) ?>"<?= $selected['role'] === $role ? ' selected' : '' ?>><?= e($t('role.'.$role)) ?></option><?php endforeach; ?></select></div>
                <?php elseif ($op === 'reset'): ?>
                    <p><?= e($t('admin.users.reset_notice')) ?></p>
                    <p><?= e(sprintf($t('profile.password.rules'), $data['min_length'], $data['max_bytes'])) ?></p>
                    <div class="sd-field"><label for="reset-password"><?= e($t('admin.users.temporary_password')) ?></label><input id="reset-password" name="temporary_password" type="password" autocomplete="new-password" required minlength="<?= (int)$data['min_length'] ?>" maxlength="<?= (int)$data['max_bytes'] ?>"></div>
                    <div class="sd-field"><label for="reset-confirm"><?= e($t('profile.password.confirm')) ?></label><input id="reset-confirm" name="confirm_password" type="password" autocomplete="new-password" required maxlength="<?= (int)$data['max_bytes'] ?>"></div>
                <?php endif; ?>
                <div class="sd-field<?= $op !== 'role' ? ' sd-span-all' : '' ?>"><label for="admin-password-<?= e($op) ?>"><?= e($t('admin.users.own_password')) ?></label><input id="admin-password-<?= e($op) ?>" name="admin_password" type="password" autocomplete="current-password" required maxlength="<?= (int)$data['max_bytes'] ?>"></div>
                <button class="sd-button<?= $op === 'deactivate' || $op === 'reset' ? ' sd-button-danger' : '' ?>" type="submit"><?= e($t($op === 'profile' ? 'profile.save' : 'admin.users.op.'.$op)) ?></button>
            </form>
        </details>
        <?php endforeach; ?>
        <p data-user-fallback><a href="/admin/users?page=<?= (int)$data['page'] ?>">К списку пользователей</a></p>
        </section>
    <?php endif; ?>
    <details class="sd-admin-section" data-action-modal data-dialog-size="wide"<?= $selected === null && $data['error'] !== '' ? ' open' : '' ?>>
        <summary><?= e($t('admin.users.op.create')) ?></summary>
        <form class="sd-form" action="/admin/users?page=<?= (int)$data['page'] ?>" method="post">
            <input type="hidden" name="_csrf" value="<?= e($data['csrf']) ?>">
            <input type="hidden" name="operation" value="create">
            <div class="sd-field"><label for="new-login"><?= e($t('dashboard.login')) ?></label><input id="new-login" name="login" autocomplete="off" required minlength="3" maxlength="64" pattern="[A-Za-z0-9._\-]{3,64}"></div>
            <div class="sd-field"><label for="new-name"><?= e($t('profile.full_name')) ?></label><input id="new-name" name="full_name" required maxlength="200"></div>
            <div class="sd-field sd-span-all"><label for="new-role"><?= e($t('dashboard.role')) ?></label><select id="new-role" name="role"><?php foreach ($roles as $role): ?><option value="<?= e($role) ?>"><?= e($t('role.'.$role)) ?></option><?php endforeach; ?></select></div>
            <?php foreach (\ServiceDesk\Services\ProfileService::CONTACT_LIMITS as $field => $limit): ?><div class="sd-field"><label for="new-<?= e($field) ?>"><?= e($t('profile.'.$field)) ?></label><input id="new-<?= e($field) ?>" name="<?= e($field) ?>" maxlength="<?= (int)$limit ?>" type="<?= $field === 'email' ? 'email' : ($field === 'phone' ? 'tel' : 'text') ?>"></div><?php endforeach; ?>
            <p><?= e(sprintf($t('profile.password.rules'), $data['min_length'], $data['max_bytes'])) ?></p>
            <div class="sd-field"><label for="new-temp-password"><?= e($t('admin.users.temporary_password')) ?></label><input id="new-temp-password" name="temporary_password" type="password" autocomplete="new-password" required minlength="<?= (int)$data['min_length'] ?>" maxlength="<?= (int)$data['max_bytes'] ?>"></div>
            <div class="sd-field"><label for="new-temp-confirm"><?= e($t('profile.password.confirm')) ?></label><input id="new-temp-confirm" name="confirm_password" type="password" autocomplete="new-password" required maxlength="<?= (int)$data['max_bytes'] ?>"></div>
            <div class="sd-field sd-span-all"><label for="new-admin-password"><?= e($t('admin.users.own_password')) ?></label><input id="new-admin-password" name="admin_password" type="password" autocomplete="current-password" required maxlength="<?= (int)$data['max_bytes'] ?>"></div>
            <button type="submit" class="sd-button"><?= e($t('admin.users.op.create')) ?></button>
        </form>
    </details>
</section>
