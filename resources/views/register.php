<section class="welcome sd-auth">
    <h1><?= e($pageTitle) ?></h1>
    <p><?= e($t('register.help')) ?></p>
    <?php if ($data['error'] !== ''): ?><div class="sd-notice sd-notice-error" role="alert"><?= e($t($data['error'])) ?></div><?php endif; ?>
    <form action="/register" method="post" class="sd-form">
        <input type="hidden" name="_csrf" value="<?= e($data['csrf']) ?>">
        <div class="sd-field" data-invitation-field<?= preg_match('/\A[a-f0-9]{64}\z/', $data['token']) === 1 ? ' hidden' : '' ?>><label for="reg-token"><?= e($t('register.token')) ?></label><input id="reg-token" data-invitation-token name="token" type="password" value="<?= e($data['token']) ?>" autocomplete="off" required minlength="64" maxlength="64" pattern="[a-f0-9]{64}"></div>
        <div class="sd-field"><label for="reg-login"><?= e($t('dashboard.login')) ?></label><input id="reg-login" name="login" value="<?= e($data['fields']['login']) ?>" autocomplete="username" required minlength="3" maxlength="64" pattern="[A-Za-z0-9._\-]{3,64}"></div>
        <div class="sd-field"><label for="reg-name"><?= e($t('profile.full_name')) ?></label><input id="reg-name" name="full_name" value="<?= e($data['fields']['full_name']) ?>" required maxlength="200" autocomplete="name"></div>
        <?php foreach (\ServiceDesk\Services\ProfileService::CONTACT_LIMITS as $field => $limit): ?>
        <div class="sd-field"><label for="reg-<?= e($field) ?>"><?= e($t('profile.'.$field)) ?></label><input id="reg-<?= e($field) ?>" name="<?= e($field) ?>" value="<?= e($data['fields'][$field]) ?>" maxlength="<?= (int)$limit ?>" type="<?= $field === 'email' ? 'email' : ($field === 'phone' ? 'tel' : 'text') ?>"></div>
        <?php endforeach; ?>
        <p><?= e(sprintf($t('profile.password.rules'), $data['min_length'], $data['max_bytes'])) ?></p>
        <div class="sd-field"><label for="reg-pass"><?= e($t('auth.password')) ?></label><input id="reg-pass" name="password" type="password" autocomplete="new-password" required minlength="<?= (int)$data['min_length'] ?>" maxlength="<?= (int)$data['max_bytes'] ?>"></div>
        <div class="sd-field"><label for="reg-confirm"><?= e($t('profile.password.confirm')) ?></label><input id="reg-confirm" name="confirm_password" type="password" autocomplete="new-password" required maxlength="<?= (int)$data['max_bytes'] ?>"></div>
        <button class="sd-button" type="submit"><?= e($t('register.submit')) ?></button>
    </form>
    <p class="sd-form-navigation"><a class="sd-button sd-button-secondary" href="/login"><?= e($t('auth.title')) ?></a></p>
</section>
