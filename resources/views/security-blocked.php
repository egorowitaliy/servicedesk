<section class="welcome sd-auth sd-two-factor">
    <h1><?= e($pageTitle) ?></h1>

    <p><?= e($data['message']) ?></p>

    <div class="sd-profile-blocked-actions">
        <a class="sd-button" href="/security">
            <?= e($t('security.title')) ?>
        </a>

        <a class="sd-button" href="/">
            <?= e($t('security.back')) ?>
        </a>
    </div>
</section>
