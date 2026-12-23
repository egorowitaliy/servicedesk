<section class="welcome sd-dashboard sd-admin-users">
    <h1><?= e($pageTitle) ?></h1>
    <?php require APP_ROOT.'/resources/views/admin-nav.php'; ?>
    <?php if ($data['error']!==''): ?><div class="sd-notice sd-notice-error" role="alert"><?= e($data['error']) ?></div><?php endif; ?>
    <?php $a=$data['ceiling']; $s=$data['control']; ?>
    <dl class="sd-info-grid">
        <div><dt>Состояние REST API</dt><dd><?= $a['enabled']&&$s['enabled']?'Включён':'Выключен' ?></dd></div>
        <div><dt>Разрешение конфигурации сервера</dt><dd><?= $a['enabled']?'Разрешено':'Запрещено' ?></dd></div>
        <div><dt>Разрешённые имена узла</dt><dd><?= e(implode(', ',$a['allowed_hosts'])?:'Не заданы') ?></dd></div>
        <div><dt>Разрешённые сети</dt><dd><?= e(implode(', ',$a['allowed_networks'])?:'Не заданы') ?></dd></div>
        <div><dt>Исключение TOTP</dt><dd><?= $a['skip_trusted_networks']?'По общей политике доверенных сетей':'Не разрешено для API' ?></dd></div>
    </dl>
    <p>Имена узлов, сети и верхнее разрешение API задаются в серверной конфигурации. Интерфейс не может расширить эти ограничения.</p>
    <details class="sd-admin-section" data-action-modal data-dialog-size="medium"<?= $data['error']!==''?' open':'' ?>>
        <summary>Настройки API и отзыв токенов</summary>
        <form class="sd-form" method="post" action="/admin/api">
            <input type="hidden" name="_csrf" value="<?= e($data['csrf']) ?>">
            <input type="hidden" name="generation" value="<?= e($s['generation']) ?>">
            <div class="sd-field"><label for="api-enabled">Доступ к API</label><select name="enabled" id="api-enabled"><option value="0"<?= !$s['enabled']||!$a['enabled']?' selected':'' ?>>Выключен</option><option value="1"<?= $s['enabled']&&$a['enabled']?' selected':'' ?><?= !$a['enabled']?' disabled':'' ?>>Включён</option></select></div>
            <div class="sd-field"><label for="api-ttl">Срок токена (секунд)</label><input id="api-ttl" name="ttl" type="number" min="60" max="3600" required value="<?= (int)$s['ttl'] ?>"></div>
            <div class="sd-field sd-span-all"><label for="api-revoke">Отозвать все токены</label><select id="api-revoke" name="revoke_all"><option value="0">Нет</option><option value="1">Да</option></select><small>Изменение состояния или срока также отзывает все ранее выданные токены и запросы TOTP.</small></div>
            <div class="sd-field sd-span-all"><label for="api-password"><?= e($t('admin.users.own_password')) ?></label><input id="api-password" name="admin_password" type="password" autocomplete="current-password" maxlength="<?= (int)$data['max_bytes'] ?>" required></div>
            <button type="submit" class="sd-button"><?= e($t('profile.save')) ?></button>
        </form>
    </details>
</section>
