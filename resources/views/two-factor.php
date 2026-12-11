<section class="welcome sd-auth sd-two-factor">
    <h1><?= e($pageTitle) ?></h1>

    <p><?= e($t('totp.prompt')) ?></p>

    <?php if (!empty($data['error'])): ?>
        <div class="sd-notice sd-notice-error" role="alert">
            <?= e($t($data['error'])) ?>
        </div>
    <?php endif; ?>

    <form action="/login/totp" method="post" class="sd-form">
        <input type="hidden"
               name="_csrf"
               value="<?= e($data['csrf']) ?>">

        <div class="sd-field">
            <label for="code"><?= e($t('totp.code')) ?></label>

            <input id="code"
                   name="code"
                   type="text"
                   maxlength="64"
                   autocomplete="one-time-code"
                   autocapitalize="none"
                   spellcheck="false"
                   required
                   autofocus>
        </div>

        <button class="sd-button" type="submit">
            <?= e($t('totp.submit')) ?>
        </button>
    </form>

    <form action="/logout" method="post"
          class="sd-totp-cancel">
        <input type="hidden"
               name="_csrf"
               value="<?= e($data['csrf']) ?>">

        <button class="sd-button" type="submit">
            <?= e($t('totp.cancel')) ?>
        </button>
    </form>
</section>
