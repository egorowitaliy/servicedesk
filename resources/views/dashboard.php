<section class="welcome sd-dashboard sd-ticket-page sd-workspace" data-ticket-summary>
    <h1><?= e($pageTitle) ?></h1>
    <div class="sd-workspace-identity"><strong><?= e($data['user']['full_name']) ?></strong><span>Логин: <?= e($data['user']['directory_login']??$data['user']['login']) ?> · Роль: <?= e($t('role.'.$data['user']['role'])) ?></span></div>
    <?php if ((int)$data['user']['must_change_password'] === 1): ?>
    <div class="sd-notice sd-notice-error"><?= e($t('dashboard.password_change')) ?></div>
    <?php else: ?>
    <h2>Работа с заявками</h2>
    <div class="sd-workspace-grid">
        <a class="sd-workspace-link" href="/tickets"><span>Все доступные заявки</span><strong data-count="all_count"><?= e((string)($data['counts']['all_count']??'—')) ?></strong></a>
        <a class="sd-workspace-link" href="/tickets?scope=mine&amp;open=1"><span>Мои открытые заявки</span><strong data-count="mine"><?= e((string)($data['counts']['mine']??'—')) ?></strong></a>
        <a class="sd-workspace-link" href="/tickets?unread=1"><span>Непрочитанные заявки</span><strong data-count="unread"><?= e((string)($data['counts']['unread']??'—')) ?></strong></a>
        <?php if($data['user']['role']!=='user'): ?>
        <a class="sd-workspace-link" href="/tickets?scope=free"><span>Свободные заявки</span><strong data-count="free"><?= e((string)($data['counts']['free']??'—')) ?></strong></a>
        <a class="sd-workspace-link" href="/tickets?scope=assigned&amp;open=1"><span>Назначенные мне (открытые)</span><strong data-count="assigned"><?= e((string)($data['counts']['assigned']??'—')) ?></strong></a>
        <?php endif; ?>
    </div>
    <nav class="sd-security-nav"><a class="sd-button" href="/tickets/new" data-dialog-link="ticket"><?= e($t('ticket.create')) ?></a></nav>
    <?php endif; ?>
    <?php if($navigation===null): ?>
    <nav class="sd-security-nav"><form action="/logout" method="post"><input type="hidden" name="_csrf" value="<?= e($data['csrf']) ?>"><button class="sd-button sd-button-secondary" type="submit"><?= e($t('auth.logout')) ?></button></form></nav>
    <?php endif; ?>
    <p class="sd-connection" data-summary-status role="status"></p>
</section>
