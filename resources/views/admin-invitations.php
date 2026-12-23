<section class="welcome sd-dashboard sd-admin-users">
    <h1><?= e($pageTitle) ?></h1>
    <?php require APP_ROOT.'/resources/views/admin-nav.php'; ?>
    <?php if ($data['error'] !== ''): ?><div class="sd-notice sd-notice-error" role="alert"><?= e($t($data['error'])) ?></div><?php endif; ?>
    <?php if ($data['link'] !== null): ?>
        <div class="sd-field"><label for="invite-link"><?= e($t('invite.copy')) ?></label><input id="invite-link" type="text" readonly autocomplete="off" value="<?= e($data['link']) ?>"></div>
        <p><?= e($t('invite.once')) ?></p>
    <?php endif; ?>
    <details class="sd-admin-section" data-action-modal data-dialog-size="medium"<?= !empty($data['settings_error']) ? ' open' : '' ?>>
        <summary><?= e($t('invite.settings')) ?></summary>
        <form class="sd-form" action="/admin/invitations" method="post">
            <input type="hidden" name="_csrf" value="<?= e($data['csrf']) ?>">
            <input type="hidden" name="operation" value="set_max_days">
            <input type="hidden" name="expected_max_days" value="<?= (int)$data['max_days'] ?>">
            <div class="sd-field"><label for="invite-max-days"><?= e($t('invite.max_days')) ?></label><input id="invite-max-days" name="max_days" type="number" min="1" max="<?= \ServiceDesk\Services\InvitationService::MAX_DAYS ?>" value="<?= (int)$data['max_days'] ?>" required></div>
            <div class="sd-field sd-invite-settings-hint"><small><?= e($t('invite.max_days_hint')) ?></small></div>
            <div class="sd-field sd-span-all"><label for="invite-settings-password"><?= e($t('admin.users.own_password')) ?></label><input id="invite-settings-password" name="admin_password" type="password" autocomplete="current-password" required maxlength="<?= (int)$data['max_bytes'] ?>"></div>
            <button type="submit" class="sd-button"><?= e($t('profile.save')) ?></button>
        </form>
    </details>
    <details class="sd-admin-section" data-action-modal data-dialog-size="medium"<?= $data['error'] !== '' && empty($data['settings_error']) ? ' open' : '' ?>>
        <summary><?= e($t('invite.create')) ?></summary>
        <form class="sd-form" action="/admin/invitations" method="post">
            <input type="hidden" name="_csrf" value="<?= e($data['csrf']) ?>">
            <input type="hidden" name="operation" value="create">
            <div class="sd-field"><label for="invite-hours"><?= e($t('invite.hours')) ?></label><input id="invite-hours" name="hours" type="number" min="1" max="<?= (int)$data['max_days'] * 24 ?>" value="24" required></div>
            <div class="sd-field"><label for="invite-max"><?= e($t('invite.max')) ?></label><input id="invite-max" name="max_uses" type="number" min="1" max="100" value="1" required></div>
            <div class="sd-field sd-span-all"><label for="invite-admin-password"><?= e($t('admin.users.own_password')) ?></label><input id="invite-admin-password" name="admin_password" type="password" autocomplete="current-password" required maxlength="<?= (int)$data['max_bytes'] ?>"></div>
            <button type="submit" class="sd-button"><?= e($t('invite.create')) ?></button>
        </form>
    </details>
    <div class="sd-table-scroll"><table class="sd-admin-table">
        <thead><tr><th>ID</th><th><?= e($t('invite.creator')) ?></th><th><?= e($t('invite.expires')) ?></th><th><?= e($t('invite.max')) ?></th><th><?= e($t('admin.users.status')) ?></th></tr></thead>
        <tbody><?php foreach ($data['rows'] as $row): ?>
        <tr><td><a href="/admin/invitations?id=<?= (int)$row['id'] ?>&amp;page=<?= (int)$data['page'] ?>"><?= (int)$row['id'] ?></a></td><td><?= e($row['creator']) ?></td><td><?= e(date('d.m.Y H:i:s', (int)$row['expires_at'])) ?></td><td><?= (int)$row['uses'] ?> / <?= (int)$row['max_uses'] ?></td><td><?= e($t($row['revoked_at'] !== null ? 'invite.revoked' : ((int)$row['expires_at'] <= time() ? 'invite.expired' : ((int)$row['uses'] >= (int)$row['max_uses'] ? 'invite.used' : 'invite.active')))) ?></td></tr>
        <?php endforeach; ?></tbody>
    </table></div>
    <nav class="sd-security-nav"><?php if ($data['page'] > 1): ?><a class="sd-button sd-button-secondary" href="/admin/invitations?page=<?= $data['page'] - 1 ?>"><?= e($t('admin.users.prev')) ?></a> <?php endif; ?><?= (int)$data['page'] ?> / <?= (int)$data['pages'] ?><?php if ($data['page'] < $data['pages']): ?> <a class="sd-button sd-button-secondary" href="/admin/invitations?page=<?= $data['page'] + 1 ?>"><?= e($t('admin.users.next')) ?></a><?php endif; ?></nav>
    <?php if ($data['selected'] !== null): $selected = $data['selected']; ?>
        <h2><?= e($t('invite.history')) ?> №<?= (int)$selected['id'] ?></h2>
        <p><?= e($t('invite.created')) ?>: <?= e(date('d.m.Y H:i:s', (int)$selected['created_at'])) ?> · <?= e($t('invite.expires')) ?>: <?= e(date('d.m.Y H:i:s', (int)$selected['expires_at'])) ?> · <?= (int)$selected['uses'] ?> / <?= (int)$selected['max_uses'] ?></p>
        <?php if ($selected['revoked_at'] !== null): ?><p><?= e($t('invite.revoked')) ?>: <?= e(date('d.m.Y H:i:s', (int)$selected['revoked_at'])) ?></p><?php endif; ?>
        <div class="sd-table-scroll"><table class="sd-admin-table"><thead><tr><th>ID</th><th><?= e($t('dashboard.login')) ?></th><th><?= e($t('admin.users.date')) ?></th></tr></thead><tbody>
        <?php foreach ($data['history'] as $use): ?><tr><td><?= (int)$use['user_id'] ?></td><td><a href="/admin/users?id=<?= (int)$use['user_id'] ?>"><?= e($use['login']) ?></a></td><td><?= e(date('d.m.Y H:i:s', (int)$use['used_at'])) ?></td></tr><?php endforeach; ?>
        </tbody></table></div>
        <?php if ($selected['revoked_at'] === null && (int)$selected['expires_at'] > time() && (int)$selected['uses'] < (int)$selected['max_uses']): ?>
        <details class="sd-admin-section" data-action-modal><summary><?= e($t('invite.revoke')) ?></summary><form class="sd-form" method="post" action="/admin/invitations?id=<?= (int)$selected['id'] ?>">
            <input type="hidden" name="_csrf" value="<?= e($data['csrf']) ?>"><input type="hidden" name="operation" value="revoke"><input type="hidden" name="id" value="<?= (int)$selected['id'] ?>">
            <div class="sd-field"><label for="invite-revoke-password"><?= e($t('admin.users.own_password')) ?></label><input id="invite-revoke-password" name="admin_password" type="password" autocomplete="current-password" required maxlength="<?= (int)$data['max_bytes'] ?>"></div>
            <button class="sd-button sd-button-danger" type="submit"><?= e($t('invite.revoke')) ?></button>
        </form></details>
        <?php endif; ?>
    <?php endif; ?>
</section>
