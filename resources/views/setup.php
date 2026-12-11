<?php
// This template is also available before application bootstrap.
$h=static fn(string $s):string=>htmlspecialchars($s,ENT_QUOTES|ENT_SUBSTITUTE,'UTF-8');
?>
<!DOCTYPE html>
<html lang="ru">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="robots" content="noindex, nofollow">
    <title><?= $h($title) ?></title>
    <link rel="stylesheet" href="/assets/css/app.css">
    <link rel="stylesheet" href="/assets/css/auth.css">
    <link rel="stylesheet" href="/assets/css/setup.css?v=2">
</head>
<body>
<header class="site-header"><div class="header-inner"><span class="brand">ServiceDesk — установка</span></div></header>
<main class="site-main sd-setup-main">
<section class="welcome sd-setup">
    <div class="sd-setup-heading">
        <h1><?= $h($title) ?></h1>
        <p<?= $status>=400?' class="sd-notice sd-notice-error" role="alert"':'' ?>><?= $h($message) ?></p>
    </div>
    <?php if ($checks): ?>
        <section class="sd-setup-section" aria-labelledby="setup-environment-heading">
            <h2 id="setup-environment-heading">1. Проверка окружения</h2>
            <dl class="sd-setup-checks">
                <?php foreach ($checks as $label=>$ok): ?>
                    <div class="sd-setup-check">
                        <dt><?= $h($label) ?></dt>
                        <dd class="<?= $ok?'sd-setup-ok':'sd-setup-failed' ?>"><?= $ok?'OK':'Не выполнено' ?></dd>
                    </div>
                <?php endforeach; ?>
            </dl>
        </section>
    <?php endif; ?>
    <?php if ($nonce!==null): ?>
    <form class="sd-form sd-setup-form" action="/setup" method="post" autocomplete="off">
        <input type="hidden" name="_csrf" value="<?= $h($nonce) ?>">
        <section class="sd-setup-section" aria-labelledby="setup-application-heading">
            <h2 id="setup-application-heading">2. Настройки приложения</h2>
            <div class="sd-setup-fields">
                <div class="sd-field sd-setup-full"><label for="setup_token">Одноразовый ключ установки</label><input id="setup_token" name="setup_token" type="password" required maxlength="64" minlength="64" autocomplete="off" aria-describedby="setup-token-hint"><small id="setup-token-hint">Ключ из файла config/setup.token (вторая строка).</small></div>
                <div class="sd-field"><label for="title">Название</label><input id="title" name="title" value="Техническая поддержка" maxlength="200" required></div>
                <div class="sd-field"><label for="organization">Организация</label><input id="organization" name="organization" maxlength="200"></div>
                <div class="sd-field"><label for="timezone">Часовой пояс</label><select id="timezone" name="timezone"><?php foreach (array_unique(['UTC',...\DateTimeZone::listIdentifiers()]) as $tz): ?><option value="<?= $h($tz) ?>"><?= $h($tz) ?></option><?php endforeach; ?></select></div>
                <div class="sd-field"><label for="attachments">Вложения</label><select id="attachments" name="attachments"><option value="0">Выключены</option><option value="1">Включены</option></select></div>
            </div>
        </section>
        <section class="sd-setup-section" aria-labelledby="setup-admin-heading">
            <h2 id="setup-admin-heading">3. Первый администратор</h2>
            <div class="sd-setup-fields">
                <div class="sd-field"><label for="full_name">ФИО</label><input id="full_name" name="full_name" maxlength="200" required autocomplete="name"></div>
                <div class="sd-field"><label for="login">Логин</label><input id="login" name="login" maxlength="64" required autocomplete="username"></div>
                <div class="sd-field"><label for="password">Пароль</label><input id="password" name="password" type="password" required autocomplete="new-password" minlength="8" maxlength="256" aria-describedby="setup-password-hint"><small id="setup-password-hint">От 8 символов, буквы, минимум одна заглавная буква и одна цифра.</small></div>
                <div class="sd-field"><label for="confirm">Повтор пароля</label><input id="confirm" name="confirm" type="password" required autocomplete="new-password" minlength="8" maxlength="256"></div>
            </div>
        </section>
        <div class="sd-setup-actions">
            <p>После создания базы завершите защиту конфигурации на сервере. Существующие экземпляры не перезаписываются.</p>
            <button class="sd-button" type="submit">Установить</button>
        </div>
    </form>
    <?php elseif ($prepared ?? false): ?>
        <section class="sd-setup-section sd-setup-completion" aria-labelledby="setup-finish-heading">
            <h2 id="setup-finish-heading">Завершение установки</h2>
            <dl class="sd-setup-checks">
                <div class="sd-setup-check"><dt>База данных и администратор</dt><dd class="sd-setup-ok">Готово</dd></div>
                <div class="sd-setup-check"><dt>Защита конфигурации</dt><dd>Ожидает</dd></div>
            </dl>
            <p>На сервере из корневого каталога экземпляра выполните от root (необязательно, Python 3.11+):</p>
            <pre><code>python3 -B bin/complete-web-setup.py</code></pre>
            <p>Без запуска помощника: выполните ручную защиту файлов по инструкции <code>docs/INSTALL.md</code>. Не исполняйте подготовленный PHP-код от root. Одноразовый ключ удаляется только после проверки конфигурации и прав.</p>
            <p>До завершения этого шага вход недоступен. После успешного завершения откройте страницу входа.</p>
            <div class="sd-setup-links"><a class="sd-button" href="/login">Перейти ко входу после завершения</a></div>
        </section>
    <?php elseif ($status===200 || $status===403 || $status===422 || ($status===503 && $checks)): ?>
        <div class="sd-setup-links"><a class="sd-button sd-button-secondary" href="/setup">Проверить состояние установки</a><?php if ($status===200 || $status===403 || $status===422): ?><a href="/login">Войти</a><?php endif; ?></div>
    <?php endif; ?>
</section>
</main>
<footer class="site-footer"><div class="footer-inner">ServiceDesk</div></footer>
</body>
</html>
