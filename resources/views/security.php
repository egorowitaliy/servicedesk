<section class="welcome sd-dashboard">
    <h1><?= e($pageTitle) ?></h1>

    <?php if (empty($data['login_enrollment'])): ?>
        <?php if ($navigation === null): ?><nav class="sd-security-nav">
            <a class="sd-button sd-button-secondary" href="/"><?= e($t('security.back')) ?></a>
        </nav><?php endif; ?>
    <?php else: ?>
        <p><?= e($t('totp.enroll_required')) ?></p>
    <?php endif; ?>

    <?php if (!empty($data['error'])): ?>
        <div class="sd-notice sd-notice-error" role="alert">
            <?= e($t($data['error'])) ?>
        </div>
    <?php endif; ?>

    <?php if (!empty($data['ad_managed'])): ?><p><?= e($t('ad.password_hint')) ?></p><?php endif; ?>
    <?php // Only the ordinary authenticated security page offers a password change.
    if (empty($data['ad_managed']) && empty($data['login_enrollment']) && !isset($data['recovery_codes']) && !isset($data['secret']) && isset($data['csrf'])): ?>
        <section class="sd-security-group" aria-labelledby="sd-password-title">
            <h2 id="sd-password-title"><?= e($t('profile.password.title')) ?></h2>
            <div class="sd-password-section">
                <?php (static function (array $data, callable $t): void {
                    $passwordFormOnly = true;
                    require __DIR__.'/password.php';
                })(['csrf'=>$data['csrf'], 'min_length'=>(int)$config['password_security']['min_length'], 'max_bytes'=>(int)$config['password_security']['max_bytes']], $t); ?>
            </div>
        </section>
        <h2 class="sd-security-group-title">Двухфакторная авторизация</h2>
    <?php endif; ?>

    <?php if (isset($data['recovery_codes'])): ?>

        <h2><?= e($t('security.recovery.title')) ?></h2>
        <p class="sd-recovery-intro">
            <?= e($t('security.recovery.message')) ?>
        </p>

        <div class="sd-recovery-list">
            <?php foreach ($data['recovery_codes'] as $i => $code): ?>
                <div class="sd-recovery-row">
                    <span class="sd-recovery-number">
                        <?= $i + 1 ?>.
                    </span>

                    <code class="sd-recovery-value"><?= e($code) ?></code>

                    <button type="button"
                            class="sd-copy-button"
                            data-copy-code>
                        Копировать
                    </button>
                </div>
            <?php endforeach; ?>
        </div>

        <div class="sd-recovery-toolbar">
            <button type="button"
                    class="sd-button"
                    id="sd-copy-all">
                Копировать все
            </button>
        </div>

        <p id="sd-copy-status" role="status"
           aria-live="polite"></p>

        <script defer
                src="/assets/js/recovery-codes.js"></script>

        <p class="sd-recovery-actions">
            <a class="sd-button" href="<?= !empty($data['password_required']) ? '/profile/password' : '/security' ?>">
                <?= e($t('security.done')) ?>
            </a>
        </p>

    <?php elseif (!$data['available']): ?>

        <p><?= e($t('security.disabled')) ?></p>

    <?php elseif ($data['enabled']): ?>

        <div class="sd-security-status">
            <?= e($t('security.enabled')) ?>
        </div>

        <p><?= e($t('security.enabled.message')) ?></p>

        <p>
            <?= e($t('security.recovery.remaining')) ?>
            <strong><?= (int) $data['remaining_codes'] ?></strong>
            / 10
        </p>

        <h3><?= e($t('security.manage.title')) ?></h3>

        <p><?= e($t('security.manage.message')) ?></p>

        <form action="/security/totp/manage"
              method="post" class="sd-form sd-totp-manage-form">

            <input type="hidden" name="_csrf"
                   value="<?= e($data['csrf']) ?>">

            <div class="sd-field">
                <label for="password">
                    <?= e($t('security.password')) ?>
                </label>

                <input id="password" name="password"
                       type="password"
                       autocomplete="current-password"
                       required>
            </div>

            <div class="sd-field">
                <label for="code">
                    <?= e($t('totp.code')) ?>
                </label>

                <input id="code" name="code"
                       type="text" maxlength="64"
                       autocomplete="one-time-code"
                       autocapitalize="none"
                       spellcheck="false"
                       required>
            </div>

            <div class="sd-security-actions">
                <button type="submit"
                        class="sd-button"
                        name="operation"
                        value="regenerate">
                    <?= e($t('security.regenerate')) ?>
                </button>

                <?php if ($data['can_disable']): ?>
                    <button type="submit"
                            class="sd-button sd-button-danger"
                            name="operation"
                            value="disable">
                        <?= e($t('security.disable')) ?>
                    </button>
                <?php endif; ?>
            </div>
        </form>

        <?php if (!$data['can_disable']): ?>
            <p><?= e($t('security.disable.forbidden')) ?></p>
        <?php endif; ?>


    <?php elseif (isset($data['secret'])): ?>

        <h2><?= e($t('security.setup.title')) ?></h2>

        <p><?= e($t('security.setup.message')) ?></p>

        <canvas
            class="sd-totp-qr"
            role="img"
            aria-label="<?= e($t('security.qr.label')) ?>"
            data-otpauth="<?= e(
                \ServiceDesk\Security\TotpUri::build(
                    $config['title'],
                    $data['account'],
                    $data['secret'],
                    !empty($data['ad_managed']) ? ($config['ad']['realm'] ?? '') : null
                )
            ) ?>"
            hidden></canvas>

        <script defer
                src="/assets/js/vendor/qrcode-generator-2.0.4.js"
                integrity="sha384-e9EFD6BGC90bkW9aDV5xbbBfzwN7G8YImHao2lfLVKV/hPB0E0go+H3I64h7oHtA"></script>

        <script defer
                src="/assets/js/totp-qr.js"></script>

        <div class="sd-manual-key">
            <?= e($data['secret']) ?>
        </div>

        <dl class="sd-profile">
            <dt><?= e($t('security.account')) ?></dt>
            <dd><?= e($data['account']) ?></dd>

            <dt><?= e($t('security.issuer')) ?></dt>
            <dd><?= e($config['title']) ?></dd>

            <dt><?= e($t('security.type')) ?></dt>
            <dd>TOTP / SHA-1 / 6 / 30 s</dd>
        </dl>

        <form action="<?= empty($data['login_enrollment']) ? '/security/totp/confirm' : '/login/totp' ?>"
              method="post" class="sd-form">

            <input type="hidden" name="_csrf"
                   value="<?= e($data['csrf']) ?>">

            <div class="sd-field">
                <label for="code">
                    <?= e($t('totp.code')) ?>
                </label>

                <input id="code" name="code" type="text"
                       inputmode="numeric"
                       pattern="[0-9]{6}" maxlength="6"
                       autocomplete="one-time-code"
                       required>
            </div>

            <button type="submit" class="sd-button">
                <?= e($t('security.enable')) ?>
            </button>
        </form>

        <form action="<?= empty($data['login_enrollment']) ? '/security/totp/cancel' : '/logout' ?>"
              method="post" class="sd-totp-cancel">

            <input type="hidden" name="_csrf"
                   value="<?= e($data['csrf']) ?>">

            <button type="submit" class="sd-button">
                <?= e($t('security.cancel')) ?>
            </button>
        </form>

    <?php else: ?>

        <div class="sd-security-status">
            <?= e($t('security.not_enabled')) ?>
        </div>

        <p><?= e($t('security.start.message')) ?></p>

        <form action="/security/totp/start"
              method="post" class="sd-form sd-totp-start-form">

            <input type="hidden" name="_csrf"
                   value="<?= e($data['csrf']) ?>">

            <div class="sd-field">
                <label for="password">
                    <?= e($t('security.password')) ?>
                </label>

                <input id="password" name="password"
                       type="password"
                       autocomplete="current-password"
                       required>
            </div>

            <button type="submit" class="sd-button">
                <?= e($t('security.start')) ?>
            </button>
        </form>

    <?php endif; ?>
</section>
