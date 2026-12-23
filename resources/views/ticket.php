<?php $ticket=$data['ticket']; $id=(int)$ticket['id']; $historical=$data['historical']??false; ?>
<section class="welcome sd-dashboard sd-admin-users sd-ticket-page" <?= $historical?'':'data-conversation' ?> data-read-message="<?= (int)($data['read_message']??0) ?>" data-read-event="<?= (int)($data['read_event']??0) ?>" data-message-gap="<?= (int)($data['message_gap']??0) ?>" data-event-gap="<?= (int)($data['event_gap']??0) ?>" data-ticket-id="<?= $id ?>" data-revision="<?= (int)$ticket['revision'] ?>" data-state-key="<?= e($data['state_key']) ?>" data-csrf="<?= e($data['csrf']) ?>" data-user-id="<?= (int)$data['actor']['id'] ?>" data-author-id="<?= (int)$ticket['author_id'] ?>" data-can-reply="<?= $data['actions']['reply']?'1':'0' ?>">
    <h1>#<?= sprintf('%06d',$id) ?> — <?= e($ticket['subject']) ?></h1>
    <nav class="sd-security-nav"><a class="sd-button sd-button-secondary" href="/tickets">К списку заявок</a><?php if($navigation===null): ?><a class="sd-button sd-button-secondary" href="/">Личный кабинет</a><?php endif; ?></nav>
    <dl class="sd-info-grid sd-ticket-meta">
        <div><dt>Статус</dt><dd data-ticket-status><?= e($t('ticket.status.'.$ticket['status'])) ?></dd></div>
        <div><dt>Очередь</dt><dd data-ticket-queue><?= e($ticket['queue_name']) ?><?= (int)$ticket['queue_active']===0?' (неактивна)':'' ?></dd></div>
        <div><dt>Автор</dt><dd><?= e($ticket['author_name']) ?></dd></div>
        <div><dt>Исполнитель</dt><dd data-ticket-operator><?= e($ticket['operator_name']??'Не назначен') ?></dd></div>
        <div><dt>Создана</dt><dd><?= e(date('d.m.Y H:i:s',(int)$ticket['created_at'])) ?></dd></div>
        <div><dt>Обновлена</dt><dd data-ticket-updated><?= e(date('d.m.Y H:i:s',(int)$ticket['updated_at'])) ?></dd></div>
    </dl>
    <?php if(!empty($data['client_metadata'])): ?>
    <details class="sd-ticket-client-context"><summary>Дополнительные сведения</summary>
        <p><small>Данные переданы клиентом и не подтверждают личность пользователя.</small></p>
        <dl class="sd-info-grid sd-ticket-meta">
        <?php foreach($data['client_metadata'] as $key=>$value): ?><div><dt><?= e($key) ?></dt><dd><?= e($value) ?></dd></div><?php endforeach; ?>
        </dl>
    </details>
    <?php endif; ?>
    <?php if($historical): ?><p><a class="sd-button sd-button-secondary" href="/tickets/view?id=<?= $id ?>">К последним сообщениям и событиям</a></p><?php endif; ?>
    <h2>Переписка</h2>
    <?php if(!empty($data['message_before'])): ?><p><a data-older-messages class="sd-button sd-button-secondary" href="/tickets/view?id=<?= $id ?>&amp;before_message=<?= (int)$data['message_before'] ?>">Предыдущие сообщения</a><?php if(!$historical&&!empty($data['message_gap'])): ?> <small data-message-gap-note>Есть более ранние непрочитанные сообщения.</small><?php endif; ?></p><?php endif; ?>
    <p class="sd-connection" data-chat-status role="status"></p>
    <div data-chat-messages class="sd-chat-messages">
    <?php foreach($data['messages'] as $m): ?><article class="sd-ticket-message<?= ((int)$m['author_id']===(int)$ticket['author_id'])===((int)$data['actor']['id']===(int)$ticket['author_id'])?' sd-message-own':'' ?>" data-message-id="<?= (int)$m['id'] ?>"><header><strong><?= e($m['author_name_snapshot']) ?></strong> · <?= e($t('role.'.$m['author_role_snapshot'])) ?> · <?= e(date('d.m.Y H:i:s',(int)$m['created_at'])) ?></header><div class="sd-ticket-text"><?= e($m['body']) ?></div><?php if(!empty($m['attachments'])): ?><ul class="sd-attachments"><?php foreach($m['attachments'] as $a): ?><li class="sd-file-card"><a href="/tickets/attachment?id=<?= e((string)$a['id']) ?>"><?= e($a['original_name']) ?></a> <small><?= e(number_format($a['size_bytes']/1048576,2,',',' ')) ?> МиБ</small></li><?php endforeach; ?></ul><?php endif; ?></article><?php endforeach; ?>
    </div>
    <?php if(!$historical&&$data['actions']['reply']): ?>
    <form class="sd-form sd-chat-reply" action="/tickets/reply" method="post" enctype="multipart/form-data" data-reply-form>
        <input type="hidden" name="_csrf" value="<?= e($data['csrf']) ?>">
        <input type="hidden" name="id" value="<?= $id ?>">
        <input type="hidden" name="reply_key" value="<?= e($data['reply_key']) ?>">
        <div class="sd-field"><label for="reply-body">Сообщение</label><textarea id="reply-body" name="body" rows="4" maxlength="10000"<?= ($data['attachments']['enabled']??false)?'':' required' ?>></textarea></div>
        <?php if(($data['attachments']['enabled']??false)===true): ?>
        <div class="sd-field sd-span-all sd-file-picker"><label for="attachment-files">Вложения</label><input id="attachment-files" name="files[]" type="file" multiple accept="<?= e(implode(',',array_map(static fn(string $ext):string=>'.'.$ext,$data['attachments']['extensions']))) ?>"><small>До <?= (int)$data['attachments']['max_files'] ?> файлов, <?= e((string)round($data['attachments']['max_file_bytes']/1048576,2)) ?> МиБ на файл, <?= e((string)round($data['attachments']['max_message_bytes']/1048576,2)) ?> МиБ суммарно. <?= e(implode(', ',array_map('strtoupper',$data['attachments']['extensions']))) ?>.</small></div>
        <?php endif; ?>
        <nav class="sd-security-nav"><button type="submit" name="mode" value="send" class="sd-button">Отправить</button><?php if($data['actions']['waiting']): ?><button type="submit" name="mode" value="waiting" class="sd-button sd-button-secondary" data-reply-wait>Отправить и ожидать ответа</button><?php endif; ?></nav>
        <p data-reply-status role="status" class="sd-connection"></p>
    </form>
    <?php endif; ?>
    <div data-stale-actions hidden class="sd-notice sd-stale-notice"><span>Состояние заявки изменилось. Обновите страницу для актуальных действий. Введённый текст не удалён.</span><a class="sd-button sd-button-secondary" data-refresh-actions href="/tickets/view?id=<?= $id ?>">Обновить действия</a></div>
    <?php $stateActions=$data['actions']; unset($stateActions['reply']); if(!$historical&&in_array(true,$stateActions,true)): ?>
    <h2>Действия с заявкой</h2>
    <div class="sd-ticket-actions" data-ticket-actions>
    <?php foreach($stateActions as $op=>$allowed): if(!$allowed) continue; if($op==='assign' && count(array_filter($data['operators'],fn($u)=>(int)$u['id']!==(int)$ticket['operator_id']))===0) continue; if($op==='transfer' && count(array_filter($data['queues'],fn($q)=>(int)$q['id']!==(int)$ticket['queue_id']))===0) continue; ?>
        <?php $expand=$op!=='claim'; if($expand): ?><details class="sd-ticket-action-expand" data-action-modal><summary class="sd-button sd-button-secondary"><?= e($t('ticket.action.'.$op)) ?></summary><?php endif; ?>
        <form class="sd-form" action="/tickets/view" method="post">
            <input type="hidden" name="_csrf" value="<?= e($data['csrf']) ?>"><input type="hidden" name="id" value="<?= $id ?>"><input type="hidden" name="revision" value="<?= (int)$ticket['revision'] ?>"><input type="hidden" name="operation" value="<?= e($op) ?>">
            <?php if($op==='claim'): ?><input type="hidden" name="claim_proof" value="<?= e($data['claim_proof']) ?>"><?php endif; ?>
            <?php if($op==='assign'): ?><div class="sd-field"><label for="ticket-assignee">Исполнитель</label><select id="ticket-assignee" name="operator_id" required><option value="">Выберите</option><?php foreach($data['operators'] as $u): if((int)$u['id']===(int)$ticket['operator_id']) continue; ?><option value="<?= (int)$u['id'] ?>"><?= e($u['full_name']) ?> (<?= e($u['login']) ?>)</option><?php endforeach; ?></select></div><?php endif; ?>
            <?php if($op==='transfer'): ?><div class="sd-field"><label for="ticket-transfer">Новая очередь</label><select id="ticket-transfer" name="queue_id" required><option value="">Выберите</option><?php foreach($data['queues'] as $q): if((int)$q['id']===(int)$ticket['queue_id']) continue; ?><option value="<?= (int)$q['id'] ?>"><?= e($q['name']) ?></option><?php endforeach; ?></select></div><?php endif; ?>
            <?php if($op==='reopen'): ?><p class="sd-action-explanation">Заявка вернётся в статус «Новая», назначение исполнителя будет снято. История и переписка сохранятся.</p><?php endif; ?>
            <?php if($op==='close'): ?><div class="sd-field"><label for="ticket-close-comment">Комментарий (необязательно)</label><textarea id="ticket-close-comment" name="comment" rows="2" maxlength="10000"></textarea></div>
<?php endif; ?>
            <button type="submit" class="sd-button<?= in_array($op,['close','return','transfer'],true)?' sd-button-secondary':'' ?>"><?= e($t('ticket.action.'.$op)) ?></button>
        </form><?php if($expand): ?></details><?php endif; ?>
    <?php endforeach; ?></div><?php endif; ?>
    <h2>История</h2>
    <?php if(!empty($data['event_before'])): ?><p><a data-older-events class="sd-button sd-button-secondary" href="/tickets/view?id=<?= $id ?>&amp;before_event=<?= (int)$data['event_before'] ?>">Предыдущие события</a><?php if(!$historical&&!empty($data['event_gap'])): ?> <small data-event-gap-note>Есть более ранние непрочитанные события.</small><?php endif; ?></p><?php endif; ?>
    <div class="sd-table-scroll"><table class="sd-admin-table"><thead><tr><th>Дата</th><th>Инициатор</th><th>Событие</th><th>Состояние</th></tr></thead><tbody data-chat-events>
    <?php foreach($data['events'] as $event): $state=json_decode($event['new_values'],true,16,JSON_THROW_ON_ERROR); ?><tr data-event-id="<?= (int)$event['id'] ?>"><td><?= e(date('d.m.Y H:i:s',(int)$event['created_at'])) ?></td><td><?= e($event['actor_name_snapshot']) ?></td><td><?php if($event['comment']!==''): ?><details class="sd-event-comment"><summary title="Открыть комментарий"><?= e($t('ticket.event.'.$event['type'])) ?></summary><div class="sd-ticket-text"><?= e($event['comment']) ?></div></details><?php else: ?><?= e($t('ticket.event.'.$event['type'])) ?><?php endif; ?></td><td><?= e($t('ticket.status.'.$state['status'])) ?> · <?= e($state['queue_name']) ?><?php if($state['operator_name']!==null): ?> · <?= e($state['operator_name']) ?><?php endif; ?></td></tr><?php endforeach; ?>
    </tbody></table></div>
</section>
