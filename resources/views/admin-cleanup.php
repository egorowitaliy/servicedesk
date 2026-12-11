<section class="welcome sd-dashboard sd-ticket-page sd-admin-users" data-dialog-page="cleanup">
<h1><?= e($pageTitle) ?></h1>
<?php require APP_ROOT.'/resources/views/admin-nav.php'; $q=$data['query'];$p=$data['preview']; ?>
<nav class="sd-security-nav"><a class="sd-button sd-button-secondary" href="/admin/maintenance">К обслуживанию</a></nav>
<p>Удаляются только закрытые заявки по дате последнего закрытия, включая переписку и вложения. История очистки сохраняется в аудите. Статистика удалённых заявок также исчезнет.</p>
<?php if($data['error']!==''): ?><p class="sd-notice sd-notice-error" role="alert"><?= e($data['error']) ?></p><?php endif; ?>
<?php if($data['flash']): $f=$data['flash']; ?><p role="status">Удалено заявок: <?= (int)$f['tickets'] ?>. Файлов: <?= (int)$f['files'] ?>. Ожидают физического удаления: <?= (int)$f['pending'] ?>.</p><?php endif; ?>
<form class="sd-form sd-admin-report-filter" method="get" action="/admin/cleanup">
<div class="sd-field"><label for="purge-from">С даты закрытия</label><input id="purge-from" name="from" type="date" required value="<?= e(is_string($q['from']??null)?$q['from']:'') ?>"></div>
<div class="sd-field"><label for="purge-to">По дату включительно</label><input id="purge-to" name="to" type="date" required value="<?= e(is_string($q['to']??null)?$q['to']:'') ?>"></div>
<div class="sd-field sd-span-all"><label for="purge-queue">Очередь</label><select name="queue" id="purge-queue"><option value="">Все</option><?php foreach($data['queues'] as $queue): ?><option value="<?= (int)$queue['id'] ?>"<?= (string)$queue['id']===($q['queue']??'')?' selected':'' ?>><?= e($queue['name']) ?></option><?php endforeach; ?></select></div>
<button class="sd-button" type="submit">Рассчитать</button>
</form>
<?php if($p&&$p['status']!=='ok'): ?><p role="alert">Укажите корректные даты и очередь.</p><?php elseif($p): ?>
<h2>Предварительный расчёт</h2><p>Всего найдено: <?= (int)$p['total'] ?>. За одну операцию удаляется до 50 заявок.</p>
<dl class="sd-info-grid"><div><dt>Заявок в партии</dt><dd><?= (int)$p['tickets'] ?></dd></div><div><dt>Сообщений</dt><dd><?= (int)$p['messages'] ?></dd></div><div><dt>Вложений</dt><dd><?= (int)$p['files'] ?></dd></div><div><dt>Объём файлов</dt><dd><?= e(number_format($p['bytes']/1048576,2,',',' ')) ?> МиБ</dd></div></dl>
<?php if($p['tickets']>0): ?><form class="sd-form" method="post" action="/admin/cleanup">
<input type="hidden" name="_csrf" value="<?= e($data['csrf']) ?>"><input type="hidden" name="fingerprint" value="<?= e($p['fingerprint']) ?>">
<?php foreach(['from','to','queue'] as $key): ?><input type="hidden" name="<?= e($key) ?>" value="<?= e($p['period'][$key]) ?>"><?php endforeach; ?>
<label><input type="checkbox" name="confirm" value="yes" required> Подтверждаю необратимое удаление выбранной партии.</label><div class="sd-field"><label for="purge-password">Ваш текущий пароль</label><input type="password" name="admin_password" id="purge-password" autocomplete="current-password" required></div><button class="sd-button sd-button-danger" type="submit">Удалить выбранные заявки</button></form><?php endif; endif; ?>
</section>
