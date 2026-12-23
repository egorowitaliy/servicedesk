<?php $activePath=$navigation['path']; $adminLinks=['/admin/users'=>'Пользователи','/admin/queues'=>'Очереди','/admin/invitations'=>'Приглашения','/admin/audit'=>'Журнал действий','/admin/statistics'=>'Статистика','/admin/maintenance'=>'Обслуживание','/admin/api'=>'API']; ?>
<nav class="sd-main-nav" aria-label="Основная навигация">
    <a href="/"<?= $activePath==='/'?' aria-current="page"':'' ?>>Главная</a>
    <a href="/tickets"<?= str_starts_with($activePath,'/tickets')?' aria-current="page"':'' ?>>Заявки</a>
    <?php if($navigation['role']==='admin'): ?>
    <details class="sd-nav-menu" data-nav-menu><summary<?= str_starts_with($activePath,'/admin/')?' class="sd-nav-active"':'' ?>>Администрирование</summary><div class="sd-nav-dropdown">
        <?php foreach($adminLinks as $url=>$label): ?><a href="<?= e($url) ?>"<?= $activePath===$url||($url==='/admin/maintenance'&&$activePath==='/admin/cleanup')?' aria-current="page"':'' ?>><?= e($label) ?></a><?php endforeach; ?>
    </div></details>
    <?php endif; ?>
    <details class="sd-nav-menu" data-nav-menu><summary<?= in_array($activePath,['/profile','/profile/password','/security'],true)?' class="sd-nav-active"':'' ?>>Профиль</summary><div class="sd-nav-dropdown">
        <a href="/profile"<?= $activePath==='/profile'?' aria-current="page"':'' ?>>Личный профиль</a><a href="/security"<?= in_array($activePath,['/security','/profile/password'],true)?' aria-current="page"':'' ?>>Безопасность</a>
        <form action="/logout" method="post"><input type="hidden" name="_csrf" value="<?= e($navigation['csrf']) ?>"><button type="submit">Выйти</button></form>
    </div></details>
</nav>
