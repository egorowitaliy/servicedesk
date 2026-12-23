'use strict';
(() => {
    const chat = document.querySelector('[data-conversation]');
    const summary = document.querySelector('[data-ticket-summary]');
    if (!chat && !summary) return;
    const period = 15000;
    const get = async (url, post = null) => {
        const response = await fetch(url, {method: post ? 'POST' : 'GET', body: post, credentials: 'same-origin', cache: 'no-store', redirect: 'error', headers: {'Accept': 'application/json'}, signal: AbortSignal.timeout(post instanceof FormData ? 90000 : 12000)});
        let data;
        try { data = await response.json(); }
        catch (error) {
            if (!response.ok) throw Object.assign(new Error('http'), {status: response.status});
            throw error;
        }
        if (!response.ok || data.status !== 'ok') throw Object.assign(new Error(data.status || 'network'), {status: response.status});
        return data;
    };
    let timer, running = false, stopped = false, backoff = period;
    let sending = false, loadingOlder = false;
    const olderErrors = new Set();
    const olderNotice = () => olderErrors.size ? 'Не удалось загрузить предыдущие записи. Повторите загрузку предыдущих сообщений или событий.' : '';
    const message = (element, text) => { if (element && element.textContent !== text) element.textContent = text; };
    const terminal = error => [401,403,404].includes(error.status);
    const explain = error => error.status === 401 ? 'Сессия истекла. Войдите снова в другой вкладке или скопируйте черновик.' : [403,404].includes(error.status) ? 'Доступ к разделу изменился. Обновите страницу.' : 'Нет связи с сервером. Повторяем запрос.';
    const status = (chat || summary).querySelector(chat ? '[data-chat-status]' : '[data-summary-status]');
    const schedule = (delay = period) => {
        clearTimeout(timer);
        if (!stopped && !document.hidden) timer = setTimeout(tick, delay);
    };
    const make = (name, value, cls) => { const el = document.createElement(name); if (value !== undefined) el.textContent = value; if (cls) el.className = cls; return el; };
    const form = chat?.querySelector('[data-reply-form]');
    const textarea = form?.querySelector('textarea');
    const fileInput = form?.querySelector('input[type=file]');
    const replyStatus = form?.querySelector('[data-reply-status]');
    chat?.querySelector('[data-refresh-actions]')?.addEventListener('click', event => {
        if ((textarea?.value || fileInput?.files.length) && !window.confirm('При обновлении страницы черновик будет потерян. Продолжить?')) event.preventDefault();
    });
    const messages = chat?.querySelector('[data-chat-messages]');
    const events = chat?.querySelector('[data-chat-events]');
    const last = (parent, attr) => parent?.lastElementChild?.getAttribute(attr) || '0';
    let mc = last(messages, 'data-message-id'), ec = last(events, 'data-event-id');
    let acknowledged = '';
    let messageGap=chat?.dataset.messageGap||'0', eventGap=chat?.dataset.eventGap||'0';
    const readMessage=chat?.dataset.readMessage||'0',readEvent=chat?.dataset.readEvent||'0';
    let allowed = chat?.dataset.canReply === '1';
    let stale = false;
    const controls = () => {
        if (form) for (const button of form.querySelectorAll('button')) button.disabled = sending || loadingOlder || !allowed || stopped || (stale && button.hasAttribute('data-reply-wait'));
    };
    function staleActions() {
        stale = true;
        const notice = chat.querySelector('[data-stale-actions]');
        if (notice) notice.hidden = false;
        for (const dialog of chat.querySelectorAll('[data-ticket-actions] dialog[open]')) dialog.close();
        for (const el of chat.querySelectorAll('[data-ticket-actions] button')) el.disabled = true;
        controls();
    }
    function appendMessage(row,older=false) {
        const own = (String(row.author_id) === chat.dataset.authorId) === (chat.dataset.userId === chat.dataset.authorId);
        const el = make('article', undefined, 'sd-ticket-message' + (own ? ' sd-message-own' : ''));
        el.dataset.messageId = String(row.id);
        const head = make('header'); head.append(make('strong', row.author_name_snapshot), document.createTextNode(' · ' + row.role_label + ' · ' + row.date));
        el.append(head, make('div', row.body, 'sd-ticket-text'));
        if (row.attachments?.length) {
            const list=make('ul',undefined,'sd-attachments');
            for(const a of row.attachments){const li=make('li',undefined,'sd-file-card');const link=make('a',a.original_name);link.href='/tickets/attachment?id='+encodeURIComponent(a.id);li.append(link,document.createTextNode(' '),make('small',(a.size_bytes/1048576).toLocaleString('ru-RU',{minimumFractionDigits:2,maximumFractionDigits:2})+' МиБ'));list.append(li);}
            el.append(list);
        }
        if(older)messages.prepend(el);else{messages.append(el);mc=String(row.id);}
    }
    function appendEvent(row,older=false) {
        const tr = make('tr'); tr.dataset.eventId = String(row.id);
        const type = make('td');
        if (row.comment) {
            const details = make('details', undefined, 'sd-event-comment');
            const trigger = make('summary', row.label);
            trigger.title = 'Открыть комментарий';
            details.append(trigger, make('div', row.comment, 'sd-ticket-text'));
            type.append(details);
        } else {
            type.textContent = row.label;
        }
        tr.append(make('td', row.date), make('td', row.actor_name_snapshot), type, make('td', row.state_label)); if(older)events.prepend(tr);else{events.append(tr);ec=String(row.id);}
    }
    async function acknowledge() {
        const m=messageGap==='0'?mc:readMessage, e=eventGap==='0'?ec:readEvent;
        if (document.hidden || acknowledged === m + ':' + e) return;
        const data = new URLSearchParams({id:chat.dataset.ticketId, _csrf:chat.dataset.csrf, message:m, event:e});
        await get('/tickets/read', data); acknowledged = m + ':' + e;
    }
    function olderHandler(link,isMessage){
        if(!link)return;
        link.addEventListener('click',async event=>{
            if(event.button!==0||event.ctrlKey||event.metaKey||event.shiftKey||event.altKey)return;
            event.preventDefault();
            if(loadingOlder||sending||stopped)return;
            const param=isMessage?'before_message':'before_event';
            const before=new URL(link.href).searchParams.get(param);
            if(!before||!/^\d+$/.test(before))return;
            loadingOlder=true;let loaded=false;link.setAttribute('aria-busy','true');controls();clearTimeout(timer);
            try{
                const data=await get('/tickets/conversation?'+new URLSearchParams({id:chat.dataset.ticketId,[param]:before}));
                const rows=isMessage?data.messages:data.events;
                const parent=isMessage?messages:events;
                const first=parent.firstElementChild, top=first?.getBoundingClientRect().top||0;
                const scrollTop=parent.scrollTop, height=parent.scrollHeight;
                for(const row of [...rows].reverse())isMessage?appendMessage(row,true):appendEvent(row,true);
                if(isMessage)parent.scrollTop=scrollTop+parent.scrollHeight-height;
                else if(first)window.scrollBy(0,first.getBoundingClientRect().top-top);
                const next=String(isMessage?data.message_before:data.event_before);
                const gap=isMessage?messageGap:eventGap;
                if(gap!=='0'&&rows.length&&BigInt(rows[0].id)<=BigInt(gap)){
                    if(isMessage)messageGap='0';else eventGap='0';
                    const note=chat.querySelector(isMessage?'[data-message-gap-note]':'[data-event-gap-note]');if(note)note.hidden=true;
                }
                if(next==='0'){
                    if(document.activeElement===link && parent.firstElementChild){parent.firstElementChild.tabIndex=-1;parent.firstElementChild.focus({preventScroll:true});}
                    link.hidden=true;
                }
                else{const url=new URL(link.href);url.searchParams.set(param,next);link.href=url.href;}
                loaded=true;olderErrors.delete(param);message(status,olderNotice());
                await acknowledge();
            }catch(error){
                if(terminal(error)){message(status,explain(error));stopped=true;allowed=false;staleActions();}
                else if (!loaded) {olderErrors.add(param);message(status,olderNotice());}
                else message(status,[olderNotice(),explain(error)].filter(Boolean).join(' '));
            }
            finally{loadingOlder=false;link.removeAttribute('aria-busy');controls();schedule(0);}
        });
    }
    olderHandler(chat?.querySelector('[data-older-messages]'),true);
    olderHandler(chat?.querySelector('[data-older-events]'),false);
    async function poll() {
        if (summary) {
            const data = await get('/tickets/summary');
            for (const el of summary.querySelectorAll('[data-count]')) if (Object.hasOwn(data.counts, el.dataset.count)) message(el, String(data.counts[el.dataset.count]));
            return false;
        }
        const data = await get('/tickets/conversation?' + new URLSearchParams({id:chat.dataset.ticketId, message:mc, event:ec}));
        if (document.hidden) return false;
        const bottom = messages.scrollHeight - messages.scrollTop - messages.clientHeight < 60;
        for (const row of data.messages) appendMessage(row);
        for (const row of data.events) appendEvent(row);
        if (bottom && data.messages.length) messages.scrollTop = messages.scrollHeight;
        message(chat.querySelector('[data-ticket-status]'), data.status_label);
        allowed = data.can_reply;
        message(chat.querySelector('[data-ticket-queue]'), data.queue_name);
        message(chat.querySelector('[data-ticket-operator]'), data.operator_name);
        message(chat.querySelector('[data-ticket-updated]'), data.updated_label);
        // A message alone changes the revision, not the available state actions.
        // Refresh optimistic concurrency guards only if the underlying state is unchanged.
        if (data.state_key !== chat.dataset.stateKey) staleActions();
        else if (!stale) {
            for (const el of chat.querySelectorAll('[data-ticket-actions] input[name="revision"]')) el.value = String(data.revision);
            for (const el of chat.querySelectorAll('[data-ticket-actions] input[name="claim_proof"]')) el.value = data.claim_proof;
            chat.dataset.revision = String(data.revision);
        }
        if (allowed && !form) staleActions();
        controls();
        await acknowledge();
        return data.messages.length === 100 || data.events.length === 100;
    }
    async function tick() {
        if (running || sending || loadingOlder || stopped || document.hidden) { if (!stopped) schedule(); return; }
        running = true;
        let delay = period;
        try {
            const more = await poll(); backoff = period; delay = more ? 150 : period;
            message(status, olderNotice());
        } catch (error) {
            message(status, terminal(error) ? explain(error) : [olderNotice(),explain(error)].filter(Boolean).join(' '));
            if (terminal(error)) { stopped = true; allowed = false; if (chat) staleActions(); }
            else { backoff = Math.min(backoff * 2, 60000); delay = backoff; }
        } finally { running = false; controls(); schedule(delay); }
    }
    let pending = null;
    const randomKey = () => Array.from(crypto.getRandomValues(new Uint8Array(32)), x => x.toString(16).padStart(2,'0')).join('');
    form?.addEventListener('submit', async event => {
        event.preventDefault();
        if (sending || loadingOlder || stopped || !allowed) return;
        const mode = event.submitter?.value || 'send';
        if (stale && mode === 'waiting') return;
        const body = textarea.value;
        const files = Array.from(fileInput?.files || []);
        if (!body.trim() && !files.length) { message(replyStatus,'Введите сообщение или выберите вложение.'); return; }
        // If a response was lost, retry the same operation key and exact payload.
        if (pending && (pending.body !== body || pending.mode !== mode || files.length !== pending.files.length || files.some((f,i)=>f!==pending.files[i]))) {
            message(replyStatus, 'Результат предыдущей отправки неизвестен. Верните прежний текст и повторите ту же отправку либо обновите страницу после проверки переписки.'); return;
        }
        const key = form.elements.reply_key.value;
        const wasUncertain = pending !== null;
        pending = {body,mode,files}; sending = true; controls(); textarea.readOnly = true; if(fileInput)fileInput.disabled=true; clearTimeout(timer);
        const data = new FormData();
        for(const [k,v] of Object.entries({_csrf:chat.dataset.csrf,id:chat.dataset.ticketId,body,mode,reply_key:key,ajax:'1',upload_count:String(files.length)}))data.append(k,v);
        for(const f of files)data.append('files[]',f,f.name);
        try {
            await get('/tickets/reply',data);
            pending = null; textarea.value = ''; if(fileInput)fileInput.value=''; form.elements.reply_key.value = randomKey();
            message(replyStatus,'Сообщение отправлено.');
        } catch (error) {
            // A rejection of a retry does not prove that the earlier request failed.
            if ([400,401,403,404,409,413,422,429].includes(error.status)) {
                if (!wasUncertain) pending = null;
                if (error.status === 409) { allowed=false; stopped=true; message(replyStatus,'Конфликт операции. Проверьте переписку и обновите страницу.'); }
                else if ([401,403,404].includes(error.status)) {
                    stopped = true; allowed = false;
                    message(replyStatus,explain(error) + (wasUncertain ? ' Результат первой отправки неизвестен. Проверьте переписку.' : ''));
                } else if (wasUncertain) {
                    message(replyStatus,'Повторная отправка отклонена, но результат первой неизвестен. Проверьте переписку или повторите с тем же текстом и файлами позже.');
                } else if ([400,413,422].includes(error.status)) message(replyStatus,'Проверьте текст, форматы и размеры вложений, свободное место и квоту.');
                else message(replyStatus,'Слишком много операций или сервер занят. Повторите позже.');
            } else message(replyStatus,'Ответ сервера не получен. Повторите отправку с тем же текстом — дубль не создастся.');
        } finally { sending = false; textarea.readOnly = false; if(fileInput)fileInput.disabled=false; controls(); schedule(100); }
    });
    document.addEventListener('visibilitychange', () => { if (document.hidden) clearTimeout(timer); else schedule(0); });
    if (messages) messages.scrollTop = messages.scrollHeight;
    schedule(0);
})();
