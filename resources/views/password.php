<?php $passwordFormOnly = $passwordFormOnly ?? false; ?>
<?php if (!$passwordFormOnly): ?>
<section class="welcome sd-dashboard" data-dialog-page="password">
    <h1><?= e($pageTitle) ?></h1>
    <?php if ($data['required']): ?>
        <p class="sd-notice sd-notice-error"><?= e($t('profile.password.required')) ?></p>
    <?php else: ?>
        <nav class="sd-security-nav"><a class="sd-button sd-button-secondary" href="/security"><?= e($t('security.title')) ?></a></nav>
    <?php endif; ?>
    <?php if ($data['error'] !== ''): ?>
        <div class="sd-notice sd-notice-error" role="alert"><?= e($t($data['error'])) ?></div>
    <?php endif; ?>
<?php endif; ?>
    <p><?= e(sprintf($t('profile.password.rules'), $data['min_length'], $data['max_bytes'])) ?></p>
    <p><?= e($t('profile.password.logout')) ?></p>
    <form action="/profile/password" method="post" class="sd-form">
        <input type="hidden" name="_csrf" value="<?= e($data['csrf']) ?>">
        <?php foreach (['password' => 'security.password', 'new_password' => 'profile.password.new', 'confirm_password' => 'profile.password.confirm'] as $field => $label): ?>
            <div class="sd-field<?= $passwordFormOnly && $field === 'password' ? ' sd-span-all' : '' ?>">
                <label for="<?= e($passwordFormOnly ? 'change-'.$field : $field) ?>"><?= e($t($label)) ?></label>
                <input id="<?= e($passwordFormOnly ? 'change-'.$field : $field) ?>" name="<?= e($field) ?>" type="password"
                       autocomplete="<?= $field === 'password' ? 'current-password' : 'new-password' ?>" required>
            </div>
        <?php endforeach; ?>
        <button class="sd-button" type="submit"><?= e($t('profile.save')) ?></button>
    </form>
<?php if (!$passwordFormOnly): ?>
    <div class="sd-dashboard-actions">
        <form action="/logout" method="post">
            <input type="hidden" name="_csrf" value="<?= e($data['csrf']) ?>">
            <button type="submit" class="sd-button"><?= e($t('auth.logout')) ?></button>
        </form>
    </div>
</section>
<?php endif; ?>
