<section class="welcome sd-dashboard sd-admin-users sd-ticket-page" data-dialog-page="ticket">
    <h1><?= e($pageTitle) ?></h1>
    <nav class="sd-security-nav"><a class="sd-button sd-button-secondary" href="/tickets">К списку заявок</a><a class="sd-button sd-button-secondary" href="/">Личный кабинет</a></nav>
    <?php if($data['error']!==''): ?><div class="sd-notice sd-notice-error" role="alert"><?= e($t($data['error'])) ?></div><?php endif; ?>
    <?php if($data['queues']===[]): ?><p>Нет активных очередей. Обратитесь к администратору.</p><?php else: ?>
    <form class="sd-form sd-ticket-create" action="/tickets" method="post" enctype="multipart/form-data">
        <input type="hidden" name="_csrf" value="<?= e($data['csrf']) ?>">
        <input type="hidden" name="create_key" value="<?= e($data['create_key']) ?>">
        <div class="sd-field"><label for="new-queue">Очередь</label><select id="new-queue" name="queue_id" required><option value="">Выберите очередь</option><?php foreach($data['queues'] as $q): ?><option value="<?= (int)$q['id'] ?>"<?= (int)$q['id']===$data['queue_id']?' selected':'' ?>><?= e($q['name']) ?></option><?php endforeach; ?></select></div>
        <div class="sd-field"><label for="new-subject">Тема</label><input id="new-subject" name="subject" required maxlength="200" value="<?= e($data['subject']) ?>"></div>
        <div class="sd-field sd-span-all"><label for="new-body">Описание</label><textarea id="new-body" name="body" maxlength="10000"<?= ($data['attachments']['enabled']??false)?'':' required' ?> rows="8"><?= e($data['body']) ?></textarea></div>
        <?php if(($data['attachments']['enabled']??false)===true): ?>
        <div class="sd-field sd-span-all sd-file-picker"><label for="attachment-files">Вложения</label><input id="attachment-files" name="files[]" type="file" multiple accept="<?= e(implode(',',array_map(static fn(string $ext):string=>'.'.$ext,$data['attachments']['extensions']))) ?>"><small>До <?= (int)$data['attachments']['max_files'] ?> файлов, <?= e((string)round($data['attachments']['max_file_bytes']/1048576,2)) ?> МиБ на файл, <?= e((string)round($data['attachments']['max_message_bytes']/1048576,2)) ?> МиБ суммарно. <?= e(implode(', ',array_map('strtoupper',$data['attachments']['extensions']))) ?>.</small></div>
        <?php endif; ?>
        <button class="sd-button" type="submit"><?= e($t('ticket.create')) ?></button>
    </form><?php endif; ?>
</section>
