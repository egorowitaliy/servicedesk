<section class="welcome sd-dashboard sd-admin-users sd-ticket-page">
    <h1><?= e($pageTitle) ?></h1>
    <?php
    $categories = [
        'all' => ['url'=>'/tickets', 'label'=>'Все заявки'],
        'mine' => ['url'=>'/tickets?scope=mine', 'label'=>'Мои заявки'],
        'unread' => ['url'=>'/tickets?unread=1', 'label'=>'Непрочитанные'],
    ];
    if ($data['actor']['role'] !== 'user') {
        $categories['free'] = ['url'=>'/tickets?scope=free', 'label'=>'Свободные'];
        $categories['assigned'] = ['url'=>'/tickets?scope=assigned', 'label'=>'Назначенные мне'];
    }
    $scope = $data['scope'];
    $onlyUnread = ($data['unread'] ?? '') === '1';
    $category = $scope === 'all' && $onlyUnread ? 'unread' : $scope;
    ?>
    <nav class="sd-security-nav sd-ticket-categories" aria-label="Категории заявок">
        <?php if($navigation===null): ?><a class="sd-button sd-button-secondary" href="/">Личный кабинет</a><?php endif; ?>
        <a class="sd-button" href="/tickets/new" data-dialog-link="ticket"><?= e($t('ticket.create')) ?></a>
        <?php foreach ($categories as $key => $item): ?>
        <a class="sd-button sd-button-secondary" href="<?= e($item['url']) ?>"<?= $key === $category ? ' aria-current="page"' : '' ?>><?= e($item['label']) ?></a>
        <?php endforeach; ?>
    </nav>
    <form class="sd-form sd-ticket-filters" action="/tickets" method="get">
        <input type="hidden" name="scope" value="<?= e($data['scope']) ?>">
        <input type="hidden" name="unread" value="<?= e($data['unread']??'') ?>"><input type="hidden" name="open" value="<?= e($data['open']??'') ?>">
        <div class="sd-field sd-ticket-search"><label for="ticket-search">Поиск по номеру или теме</label><input id="ticket-search" name="q" maxlength="200" value="<?= e($data['search']) ?>"></div>
        <div class="sd-field"><label for="ticket-status">Статус</label><select id="ticket-status" name="status"><option value="">Все</option><?php foreach(['new','in_progress','waiting_user','closed'] as $s): ?><option value="<?= e($s) ?>"<?= $data['filter_status']===$s?' selected':'' ?>><?= e($t('ticket.status.'.$s)) ?></option><?php endforeach; ?></select></div>
        <div class="sd-field"><label for="ticket-queue">Очередь</label><select id="ticket-queue" name="queue"><option value="">Все</option><?php foreach($data['queues'] as $q): ?><option value="<?= (int)$q['id'] ?>"<?= (string)$q['id']===(string)$data['queue']?' selected':'' ?>><?= e($q['name']) ?></option><?php endforeach; ?></select></div>
        <div class="sd-ticket-filter-actions"><button class="sd-button" type="submit">Найти</button><a class="sd-button sd-button-secondary" href="/tickets">Сбросить</a></div>
        <details class="sd-ticket-extra-filters"<?= !empty($data['period']['from'])||!empty($data['period']['to'])||!empty($data['author'])||!empty($data['assignee'])?' open':'' ?>><summary>Дополнительные фильтры</summary>
            <div class="sd-admin-report-filter">
                <div class="sd-field"><label for="ticket-from">Создана с даты</label><input id="ticket-from" type="date" name="from" value="<?= e($data['period']['from']??'') ?>"></div>
                <div class="sd-field"><label for="ticket-to">Создана по дату включительно</label><input id="ticket-to" type="date" name="to" value="<?= e($data['period']['to']??'') ?>"></div>
                <?php if($data['actor']['role']==='admin'): foreach(['author'=>'Автор','assignee'=>'Исполнитель'] as $key=>$label): ?><div class="sd-field"><label for="filter-<?= e($key) ?>"><?= e($label) ?></label><select id="filter-<?= e($key) ?>" name="<?= e($key) ?>"><option value="">Все</option><?php foreach($data['people']??[] as $person): ?><option value="<?= (int)$person['id'] ?>"<?= (string)$person['id']===(string)($data[$key]??'')?' selected':'' ?>><?= e($person['full_name']) ?> (<?= e($person['login']) ?>)</option><?php endforeach; ?></select></div><?php endforeach; endif; ?>
            </div>
        </details>
    </form>
    <p class="sd-ticket-result">Найдено: <?= (int)$data['total'] ?> · <?= e($categories[$category]['label']) ?><?php if($onlyUnread && $category !== 'unread'): ?> · Только непрочитанные<?php endif; ?><?php if(($data['open']??'')==='1'): ?> · Только открытые<?php endif; ?></p>
    <p class="sd-connection" data-ticket-summary>Непрочитанных заявок: <strong data-count="unread">—</strong><?php if($data['actor']['role']!=='user'): ?> · Свободных: <strong data-count="free">—</strong><?php endif; ?> <span data-summary-status role="status"></span></p>
    <div class="sd-table-scroll"><table class="sd-admin-table">
        <thead><tr><th>Номер</th><th>Тема</th><th>Очередь</th><th>Статус</th><th>Автор</th><th>Исполнитель</th><th>Обновлено</th></tr></thead>
        <tbody><?php foreach($data['rows'] as $r): ?><tr<?= ($r['unread']??0)>0?' class="sd-ticket-unread"':'' ?>><td><a href="/tickets/view?id=<?= (int)$r['id'] ?>">#<?= sprintf('%06d',(int)$r['id']) ?></a></td><td><a href="/tickets/view?id=<?= (int)$r['id'] ?>"><?= e($r['subject']) ?></a><?php if(($r['unread']??0)>0): ?> <span class="sd-unread-count">Не прочитано</span><?php endif; ?></td><td><?= e($r['queue_name']) ?></td><td><?= e($t('ticket.status.'.$r['status'])) ?></td><td><?= e($r['author_name']) ?></td><td><?= e($r['operator_name']??'—') ?></td><td><?= e(date('d.m.Y H:i',(int)$r['updated_at'])) ?></td></tr><?php endforeach; ?>
        <?php if($data['rows']===[]): ?><tr><td colspan="7">Заявок нет.</td></tr><?php endif; ?></tbody>
    </table></div>
    <nav class="sd-security-nav" aria-label="Страницы заявок">
        <?php foreach([-1,1] as $step): $page=(int)$data['page']+$step; if($page<1||$page>$data['pages']) continue; $url='/tickets?'.http_build_query(['scope'=>$data['scope'],'status'=>$data['filter_status'],'queue'=>$data['queue'],'q'=>$data['search'],'unread'=>$data['unread']??'','open'=>$data['open']??'','from'=>$data['period']['from']??'','to'=>$data['period']['to']??'','author'=>$data['author']??'','assignee'=>$data['assignee']??'','page'=>$page],'','&',PHP_QUERY_RFC3986); ?>
        <a class="sd-button sd-button-secondary" href="<?= e($url) ?>"><?= $step<0?'Назад':'Далее' ?></a><?php endforeach; ?>
        <span><?= (int)$data['page'] ?> / <?= (int)$data['pages'] ?></span>
    </nav>
</section>
