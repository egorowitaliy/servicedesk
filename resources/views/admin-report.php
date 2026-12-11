<?php $kind=$data['kind']; $period=$data['period']??[]; $size=static fn($n)=>$n===false?'Недоступно':number_format((float)$n/1048576,2,',',' ').' МиБ'; $duration=static function($n){if($n===null)return '—';$n=max(0,(int)round($n));if($n>=86400)return intdiv($n,86400).' д.';$parts=[];foreach([3600=>'ч.',60=>'мин.',1=>'сек.'] as $unit=>$label){$v=intdiv($n,$unit);if($v)$parts[]=$v.' '.$label;$n%=$unit;}return $parts?implode(' ',$parts):'0 сек.';}; ?>
<section class="welcome sd-dashboard sd-ticket-page sd-admin-users">
<h1><?= e($pageTitle) ?></h1>
<?php require APP_ROOT.'/resources/views/admin-nav.php'; ?>
<?php if($kind!=='maintenance'): ?>
<form class="sd-form sd-admin-report-filter" method="get" action="/admin/<?= e($kind) ?>">
    <div class="sd-field"><label for="report-from">С даты</label><input id="report-from" name="from" type="date" value="<?= e($period['from']) ?>"></div>
    <div class="sd-field"><label for="report-to">По дату включительно</label><input id="report-to" name="to" type="date" value="<?= e($period['to']) ?>"></div>
    <?php if($kind==='audit'): ?>
    <div class="sd-field"><label for="report-actor">Администратор</label><select id="report-actor" name="actor"><option value="">Все</option><?php foreach($data['actors'] as $a): ?><option value="<?= (int)$a['id'] ?>"<?= (string)$a['id']===(string)$data['who']?' selected':'' ?>><?= e($a['login']) ?></option><?php endforeach; ?></select></div>
    <div class="sd-field"><label for="report-action">Действие</label><select id="report-action" name="action"><option value="">Все</option><?php foreach(\ServiceDesk\Services\AdminReportService::ACTIONS as $a): ?><option value="<?= e($a) ?>"<?= $a===$data['action']?' selected':'' ?>><?= e($t('admin.audit.'.$a)) ?></option><?php endforeach; ?></select></div>
    <?php endif; ?>
    <nav class="sd-security-nav sd-span-all"><button class="sd-button" type="submit">Показать</button><a class="sd-button sd-button-secondary" href="/admin/<?= e($kind) ?>">Сбросить</a></nav>
</form>
<?php endif; ?>
<?php if($kind==='audit'): ?>
<p>Всего событий: <?= (int)$data['total'] ?></p>
<div class="sd-table-scroll"><table class="sd-admin-table"><thead><tr><th>Дата</th><th>Администратор</th><th>Действие</th><th>Объект</th><th>Подробности</th></tr></thead><tbody>
<?php foreach($data['events'] as $event): $details=\ServiceDesk\Services\AdminReportService::details($event); $type=['user'=>'Пользователь','queue'=>'Очередь','invitation'=>'Приглашение','maintenance'=>'Обслуживание'][$event['target_type']]??'Объект'; ?>
<tr><td><?= e(date('d.m.Y H:i:s',(int)$event['created_at'])) ?></td><td><?= e($event['actor_login']) ?></td><td><?= e($t('admin.audit.'.$event['action'])) ?></td><td><?= e($event['target_name']??$type) ?><?php if($event['target_name']===null && $event['target_type']!=='maintenance'): ?> №<?= (int)$event['target_id'] ?><?php endif; ?></td><td><?php if($details): ?><div><?= e(implode(' · ',$details)) ?></div><?php endif; ?><details class="sd-audit-detail"><summary>Технические данные</summary><div class="sd-audit-technical">Объект: <?= e($type) ?> · ID <?= (int)$event['target_id'] ?><?php if($event['target_name']!==null&&!($event['historical_name']??false)): ?> · текущее название<?php endif; ?></div><?php foreach($event['operator_details']??[] as $line): ?><div><?= e($line) ?></div><?php endforeach; ?><div class="sd-audit-id">Request ID: <code><?= e($event['request_id']) ?></code></div></details></td></tr>
<?php endforeach; ?>
<?php if(!$data['events']): ?><tr><td colspan="5">Нет событий за выбранный период.</td></tr><?php endif; ?>
</tbody></table></div>
<nav class="sd-security-nav"><?php foreach([-1,1] as $step): $page=$data['page']+$step;if($page<1||$page>$data['pages'])continue; ?><a class="sd-button sd-button-secondary" href="<?= e('/admin/audit?'.http_build_query(['from'=>$period['from'],'to'=>$period['to'],'actor'=>$data['who'],'action'=>$data['action'],'page'=>$page])) ?>"><?= $step<0?'Назад':'Далее' ?></a><?php endforeach; ?><span><?= (int)$data['page'] ?> / <?= (int)$data['pages'] ?></span></nav>
<?php elseif($kind==='statistics'): $m=$data['metrics']; ?>
<h2>За выбранный период</h2><div class="sd-workspace-grid">
<?php foreach(['Создано'=>(int)$m['created'],'Закрыто (уникальных заявок)'=>(int)$m['closed'],'Среднее до первого ответа'=>$duration($m['response_seconds']),'Среднее до первого закрытия'=>$duration($m['close_seconds'])] as $label=>$value): ?><div class="sd-workspace-link"><span><?= e($label) ?></span><strong<?= str_starts_with($label,'Среднее')?' class="sd-duration"':'' ?> title="<?= e(str_starts_with($label,'Среднее')?(($n=$label==='Среднее до первого ответа'?$m['response_seconds']:$m['close_seconds'])===null?'Нет данных':(string)round((float)$n).' сек.'):(string)$value) ?>"><?= e((string)$value) ?></strong></div><?php endforeach; ?></div>
<p>Средние рассчитаны по заявкам, созданным за период, в календарном времени. Первый ответ: <?= (int)$m['responded'] ?> из <?= (int)$m['created'] ?>; первое закрытие: <?= (int)$m['first_closed'] ?> из <?= (int)$m['created'] ?>. Закрыто — заявки с событием закрытия за период, независимо от даты создания.</p>
<h2>Текущая нагрузка по очередям</h2><div class="sd-table-scroll"><table class="sd-admin-table"><thead><tr><th>Очередь</th><th>Открыто</th><th>Новые</th><th>В работе</th><th>Ожидают ответа</th></tr></thead><tbody><?php foreach($data['queues'] as $q): ?><tr><td><?= e($q['name']) ?><?= (int)$q['is_active']===0?' (неактивна)':'' ?></td><?php foreach(['total','new_count','in_progress','waiting_user'] as $key): ?><td><?= (int)$q[$key] ?></td><?php endforeach; ?></tr><?php endforeach; ?></tbody></table></div>
<h2>Текущая нагрузка операторов</h2><div class="sd-table-scroll"><table class="sd-admin-table"><thead><tr><th>Исполнитель</th><th>Открыто</th><th>В работе</th><th>Ожидают ответа</th></tr></thead><tbody><?php foreach($data['operators'] as $u): ?><tr><td><?= e($u['full_name']) ?> (<?= e($u['login']) ?>)</td><?php foreach(['total','in_progress','waiting_user'] as $key): ?><td><?= (int)$u[$key] ?></td><?php endforeach; ?></tr><?php endforeach; ?></tbody></table></div>
<?php else: ?>
<div class="sd-maintenance-grid">
<section class="sd-maintenance-section"><h2>Состояние системы</h2>
<dl class="sd-parameter-list"><?php foreach(['Версия приложения'=>$data['version'],'PHP'=>$data['php'],'SQLite'=>(string)$data['sqlite'],'Размер базы'=>$size($data['db_bytes']),'Вложения'=>(string)$data['attachments']['count'],'Объём вложений'=>$size($data['attachments']['bytes']),'Квота вложений'=>$size($data['quota']),'Свободно на диске хранилища'=>$size($data['free'])] as $label=>$value): ?><div><dt><?= e($label) ?></dt><dd><?= e($value) ?></dd></div><?php endforeach; ?></dl></section>
<section class="sd-maintenance-section"><h2>Резервирование</h2><?php $bs=$data['backup_status']??null; ?>
<dl class="sd-parameter-list">
<div><dt>Последний запуск</dt><dd><?= $bs?e(match($bs['status']) {'ok'=>'Успешно','running'=>'Выполняется','error'=>'Ошибка',default=>'Нет данных'}):'Нет данных' ?></dd></div>
<div><dt>Время последнего запуска</dt><dd><?= $bs?e(date('d.m.Y H:i:s',$bs['at'])):'—' ?></dd></div>
<div><dt>Последняя успешная копия</dt><dd><?= $bs&&is_int($bs['last_success']??null)?e(date('d.m.Y H:i:s',$bs['last_success'])):'—' ?></dd></div>
</dl><?php if (!$bs || !is_int($bs['last_success']??null) || $bs['last_success'] < time()-129600): ?><p role="status">Нет подтверждённой успешной копии за последние 36 часов. Проверьте расписание и журнал резервирования.</p><?php endif; ?>
<p>Содержимое копий недоступно веб-приложению.</p></section>
<section class="sd-maintenance-section sd-span-all"><h2>Очистка</h2><?php if(is_array($data['cleanup_flash']??null)): $f=$data['cleanup_flash']; ?><div class="sd-status" role="status">Удалено заявок: <?= (int)$f['tickets'] ?>. Файлов: <?= (int)$f['files'] ?>. Ожидают физического удаления: <?= (int)$f['pending'] ?>.</div><?php endif; ?>
<dl class="sd-parameter-list"><div><dt>Автоматическая очистка</dt><dd>Отключена</dd></div><div><dt>Файлов ожидают удаления</dt><dd><?= (int)($data['pending_files']??0) ?></dd></div></dl>
<div class="sd-maintenance-actions"><a class="sd-button sd-button-secondary" href="/admin/cleanup" data-dialog-link="cleanup">Очистка закрытых заявок</a></div></section>
</div>
<?php endif; ?>
</section>
