<section class="welcome sd-dashboard">
    <h1><?= e($pageTitle) ?></h1>
    <?php if ($navigation === null): ?><nav class="sd-security-nav"><a class="sd-button sd-button-secondary" href="/"><?= e($t('security.back')) ?></a></nav><?php endif; ?>
    <dl class="sd-profile sd-profile-identity">
        <dt><?= e($t('dashboard.login')) ?></dt><dd><?= e($data['user']['directory_login']??$data['user']['login']) ?></dd>
        <dt><?= e($t('dashboard.role')) ?></dt><dd><?= e($t('role.' . $data['user']['role'])) ?></dd>
    </dl>
    <?php if (!empty($data['saved'])): ?>
        <p class="sd-security-status" role="status"><?= e($t('profile.saved')) ?></p>
    <?php endif; ?>
    <?php if ($data['error'] !== ''): ?>
        <div class="sd-notice sd-notice-error" role="alert"><?= e($t($data['error'])) ?></div>
    <?php endif; ?>
    <?php if (!empty($data['draft'])): ?>
        <details><summary>Ваши несохранённые изменения</summary><dl class="sd-profile">
        <?php foreach ($data['draft'] as $field=>$value): ?><dt><?= e($t('profile.'.$field)) ?></dt><dd><?= e((string)$value) ?></dd><?php endforeach; ?>
        </dl></details>
    <?php endif; ?>
    <form action="/profile" method="post" class="sd-form">
        <input type="hidden" name="_csrf" value="<?= e($data['csrf']) ?>">
        <input type="hidden" name="profile_stamp" value="<?= e(\ServiceDesk\Repositories\UserRepository::profileStamp($data['user'])) ?>">
        <div class="sd-field">
            <label for="full-name"><?= e($t('profile.full_name')) ?></label>
            <input id="full-name" name="full_name" type="text" autocomplete="name" required maxlength="<?= \ServiceDesk\Services\ProfileService::NAME_LIMIT ?>" value="<?= e($data['user']['full_name']) ?>">
        </div>
        <?php foreach (\ServiceDesk\Services\ProfileService::CONTACT_LIMITS as $field => $limit): ?>
            <div class="sd-field">
                <label for="<?= e($field) ?>"><?= e($t('profile.' . $field)) ?></label>
                <input id="<?= e($field) ?>" name="<?= e($field) ?>"
                       type="<?= $field === 'email' ? 'email' : ($field === 'phone' ? 'tel' : 'text') ?>"
                       maxlength="<?= $limit ?>" value="<?= e($data['user'][$field]) ?>">
            </div>
        <?php endforeach; ?>
        <div class="sd-field">
            <label for="theme"><?= e($t('profile.theme')) ?></label>
            <select id="theme" name="theme">
                <?php foreach (['system', 'light', 'dark'] as $option): ?>
                    <option value="<?= e($option) ?>"<?= $data['user']['theme'] === $option ? ' selected' : '' ?>><?= e($t('profile.theme.' . $option)) ?></option>
                <?php endforeach; ?>
            </select>
        </div>
        <button class="sd-button" type="submit"><?= e($t('profile.save')) ?></button>
    </form>
    <div class="sd-dashboard-actions">
        <a class="sd-button" href="/security"><?= e($t('security.title')) ?></a>
    </div>
</section>
