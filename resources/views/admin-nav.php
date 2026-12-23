<?php if ($navigation === null): ?>
<nav class="sd-security-nav" aria-label="Администрирование">
<?php foreach(['/'=>'Личный кабинет','/admin/users'=>'Пользователи','/admin/queues'=>'Очереди','/admin/invitations'=>'Приглашения','/admin/audit'=>'Журнал действий','/admin/statistics'=>'Статистика','/admin/maintenance'=>'Обслуживание','/admin/api'=>'API'] as $url=>$label): ?><a class="sd-button sd-button-secondary" href="<?= e($url) ?>"><?= e($label) ?></a><?php endforeach; ?>
</nav>
<?php endif; ?>
