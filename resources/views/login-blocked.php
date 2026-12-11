<section class="welcome sd-auth">
    <h1><?= e($pageTitle) ?></h1>

    <p><?= e($t($data['message'] ?? 'auth.blocked.message')) ?></p>

    <div class="sd-blocked-time">
        <div><?= e($t('auth.blocked.remaining')) ?></div>

        <strong class="sd-countdown"
                data-retry-seconds="<?= (int) $data['seconds'] ?>">
            <?= e(sprintf(
                '%02d:%02d',
                intdiv($data['seconds'], 60),
                $data['seconds'] % 60
            )) ?>
        </strong>
    </div>

    <p><?= e($t('auth.blocked.reload')) ?></p>

    <a class="sd-ban-refresh sd-button" href="/login">
        <?= e($t('auth.retry')) ?>
    </a>
</section>
