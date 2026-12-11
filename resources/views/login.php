<section class="welcome sd-auth">
    <h1><?= e($pageTitle) ?></h1>

    <?php if (!empty($data['error'])): ?>
        <div class="sd-notice sd-notice-error" role="alert">
            <?= e($t($data['error'])) ?>

            <?php if (isset($data['remaining'])): ?>
                <div class="sd-remaining">
                    <?= e($t('auth.remaining')) ?>
                    <strong><?= (int) $data['remaining'] ?></strong>
                </div>
            <?php endif; ?>
        </div>
    <?php endif; ?>

    <form action="/login" method="post" class="sd-form">
        <input type="hidden" name="_csrf" value="<?= e($data['csrf']) ?>">

        <div class="sd-field">
            <label for="login"><?= e($t('auth.login')) ?></label>

            <input id="login"
                   name="login"
                   type="text"
                   maxlength="64"
                   autocomplete="username"
                   autocapitalize="none"
                   spellcheck="false"
                   required
                   autofocus>
        </div>

        <div class="sd-field">
            <label for="password"><?= e($t('auth.password')) ?></label>

            <input id="password"
                   name="password"
                   type="password"
                   autocomplete="current-password"
                   required>
        </div>

        <button class="sd-button" type="submit">
            <?= e($t('auth.submit')) ?>
        </button>
    </form>
</section>
