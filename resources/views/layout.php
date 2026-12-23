<!DOCTYPE html>
<html lang="<?= e($config['locale']) ?>" data-theme="<?= e($theme) ?>" data-palette="<?= ($config['appearance_palette'] ?? null) === 'graphite' ? 'graphite' : 'slate' ?>">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="robots" content="noindex, nofollow">
    <meta name="color-scheme" content="light dark">

    <title><?= e($pageTitle) ?> — <?= e($config['title']) ?></title>

    <link rel="icon" type="image/png" href="/favicon.ico?v=<?= e(APP_VERSION) ?>">
    <link rel="stylesheet"
          href="/assets/css/app.css?v=<?= e(APP_VERSION) ?>-b1e1e2d51bb7">
    <link rel="stylesheet"
          href="/assets/css/auth.css?v=<?= e(APP_VERSION) ?>-a8cccb97246c">

    <script defer
            src="/assets/js/auth.js?v=<?= e(APP_VERSION) ?>"></script>
    <link rel="stylesheet"
          href="/assets/css/totp-qr.css">
    <script defer src="/assets/js/conversations.js?v=<?= e(APP_VERSION) ?>-2a7ce2ca0f8a"></script>
    <script defer src="/assets/js/admin-ui.js?v=<?= e(APP_VERSION) ?>-5ee25c9d707f"></script>
</head>
<body>
    <header class="site-header">
        <div class="header-inner">
            <a class="brand" href="/">
                <?php if (($config['header_brand_icon'] ?? false) === true): ?><img src="/favicon.ico?v=<?= e(APP_VERSION) ?>" alt="" width="28" height="28"><?php endif; ?>
                <span><?= e($config['title']) ?><?php if (($config['header_show_organization'] ?? false) === true && is_string($config['organization'] ?? null) && trim($config['organization']) !== '' && $config['organization'] !== $config['title']): ?><small class="sd-brand-organization"><?= e($config['organization']) ?></small><?php endif; ?></span>
            </a>
            <?php if ($navigation !== null): require APP_ROOT.'/resources/views/main-nav.php'; endif; ?>
        </div>
    </header>

    <main class="site-main">
        <?= $pageContent ?>
    </main>

    <footer class="site-footer">
        <div class="footer-inner">
            <span>ServiceDesk v<?= e(APP_VERSION) ?></span>

            <?php if ($navigation !== null): ?>
            <span>
                <?= e($t('footer.developer')) ?>
                <a href="<?= e($config['developer_url']) ?>"
                   target="_blank"
                   rel="noopener noreferrer"><?= e($config['developer_name']) ?></a>
                ·
                <a href="<?= e($config['developer_telegram']) ?>"
                   target="_blank"
                   rel="noopener noreferrer"><?= e($t('footer.telegram')) ?></a>
            </span>
            <?php endif; ?>
        </div>
    </footer>
</body>
</html>
