'use strict';
(() => {
    const menus = [...document.querySelectorAll('[data-nav-menu]')];
    for (const menu of menus) {
        menu.addEventListener('toggle', () => { if(menu.open) for(const other of menus) if(other!==menu) other.open=false; });
        menu.addEventListener('keydown', e => { if(e.key==='Escape'&&menu.open){menu.open=false;menu.querySelector('summary').focus();e.preventDefault();} });
    }
    document.addEventListener('click', e => { for(const menu of menus) if(!menu.contains(e.target))menu.open=false; });
    if(typeof HTMLDialogElement==='undefined'||!HTMLDialogElement.prototype.showModal)return;
    function make(tag, cls, text) {
        const el=document.createElement(tag); if(cls)el.className=cls; if(text!==undefined)el.textContent=text; return el;
    }
    function cancelButton(dialog, onCancel=()=>dialog.close(), label='Отмена') {
        const b=make('button','sd-button sd-button-secondary',label);b.type='button';b.addEventListener('click',onCancel);return b;
    }
    function makeDialog(label,size,trigger,removeOnClose=false) {
        const dialog=make('dialog','sd-action-dialog sd-dialog-'+size);
        const header=make('div','sd-dialog-header');
        const title=make('h2','',label);
        header.append(title);dialog.append(header);dialog.setAttribute('aria-label',label);
        dialog.addEventListener('close',()=>{
            for(const input of dialog.querySelectorAll('input[type=password]'))input.value='';
            if(removeOnClose)dialog.remove();
            if(trigger.isConnected&&!trigger.disabled)trigger.focus();
        });
        return dialog;
    }
    // Delegation also covers history rows appended by the conversation poller.
    document.addEventListener('click', event => {
        const summary = event.target.closest('.sd-event-comment > summary');
        if (!summary || document.querySelector('dialog[open]')) return;
        const text = summary.parentElement.querySelector('.sd-ticket-text');
        if (!text) return;
        const dialog = makeDialog('Комментарий к событию','wide',summary,true);
        const content = make('div','sd-ticket-text sd-event-comment-body',text.textContent);
        const actions = make('div','sd-dialog-actions');
        actions.append(cancelButton(dialog,()=>dialog.close(),'Закрыть'));
        dialog.append(content,actions);
        document.body.append(dialog);
        try { dialog.showModal(); event.preventDefault(); }
        catch { dialog.remove(); } // Native details remains the no-JS fallback.
    });
    function formActions(form,dialog,onCancel=()=>dialog.close(),label='Отмена') {
        const submits=[...form.querySelectorAll('button[type=submit]')];
        if(!submits.length){form.append(cancelButton(dialog,onCancel,label));return;}
        const actions=make('div','sd-dialog-actions sd-span-all');
        const primary=make('div','sd-dialog-primary');
        // Move the existing submit controls, retaining name/value, disabled state and form association.
        form.append(actions);actions.append(primary,cancelButton(dialog,onCancel,label));primary.append(...submits);
    }
    for(const details of document.querySelectorAll('[data-action-modal]')){
        const summary=details.querySelector('summary'), form=details.querySelector('form');
        if(!summary||!form)continue;
        const wasOpen=details.open;
        // Failed POST pages may contain multiple expanded actions. Keep them visible inline.
        if(wasOpen&&document.querySelector('.sd-notice-error'))continue;
        const label=summary.textContent.trim(), trigger=make('button','sd-button sd-button-secondary sd-modal-trigger',label);
        trigger.type='button';
        if(details.dataset.actionGroup)trigger.dataset.actionGroup=details.dataset.actionGroup;
        const size=details.dataset.dialogSize==='wide'?'wide':details.dataset.dialogSize==='medium'?'medium':'compact';
        const dialog=makeDialog(label,size,trigger);
        formActions(form,dialog);dialog.append(form);details.replaceWith(trigger,dialog);
        trigger.addEventListener('click',()=>{if(!trigger.disabled&&!document.querySelector('dialog[open]'))dialog.showModal();});
        if(wasOpen&&!document.querySelector('dialog[open]'))dialog.showModal();
    }
    // Same-origin GET only. POSTs retain their original routes and ordinary server-side validation/PRG.
    const routes={ticket:'/tickets/new',password:'/profile/password',cleanup:'/admin/cleanup'};
    let loading=false;
    // Account management: a single dialog with a card and one action form at a time.
    // Ordinary links, server POST/PRG and inline non-JS fallback remain available.
    function userCard(card, trigger, direct=false) {
        const id=card.dataset.userCard, login=card.dataset.userLogin;
        if(!/^[1-9][0-9]*$/.test(id)||!login)throw new Error('Invalid account card');
        const operations=[...card.querySelectorAll('[data-user-operation]')];
        const allowed=['profile','role','activate','deactivate','reset','revoke'];
        const names=operations.map(d=>d.dataset.userOperation);
        const auth=card.dataset.userAuth;
        if(auth!=='local'&&auth!=='ad')throw new Error('Invalid account authentication type');
        const expected=['profile','role','revoke',names.includes('activate')?'activate':'deactivate'];
        if(auth==='local')expected.push('reset');
        if(names.length!==expected.length||new Set(names).size!==expected.length||!expected.every(n=>names.includes(n)))throw new Error('Unexpected account actions');
        const disabledResets=[...card.querySelectorAll('[data-user-disabled-reset]')];
        if(disabledResets.length!==(auth==='ad'?1:0))throw new Error('Invalid disabled reset action');
        const disabledReset=disabledResets[0];
        if(disabledReset&&(!disabledReset.title||disabledReset.querySelectorAll('button').length!==1||!disabledReset.querySelector('button').disabled||disabledReset.querySelector('form')))throw new Error('Invalid disabled reset control');
        const actions=operations.map(details=>{
            const summary=details.querySelector('summary'), form=details.querySelector('form');
            if(!summary||!form||!allowed.includes(details.dataset.userOperation))throw new Error('Invalid account form');
            const url=new URL(form.getAttribute('action'),location.origin);
            if(url.origin!==location.origin||url.pathname!=='/admin/users'||form.method.toLowerCase()!=='post'||form.elements.namedItem('target_id')?.value!==id||form.elements.namedItem('operation')?.value!==details.dataset.userOperation||!form.elements.namedItem('_csrf')||!form.elements.namedItem('target_version')||!form.elements.namedItem('admin_password'))throw new Error('Unexpected account form');
            return {details,form,label:summary.textContent.trim()};
        });
        const dialog=makeDialog('Учётная запись: '+login,'wide',trigger,true);
        const title=dialog.querySelector('h2'), body=make('div','sd-dialog-content');
        const group=make('div','sd-user-actions');
        const clear=()=>{for(const {form} of actions)for(const input of form.querySelectorAll('input[type=password]'))input.value='';};
        let last=null;
        function showCard(focus=true){
            clear(); title.textContent='Учётная запись: '+login;dialog.setAttribute('aria-label',title.textContent);
            body.replaceChildren(card);if(focus)(last||group.querySelector('button')).focus();
        }
        function showForm(action,button){
            clear();last=button;title.textContent=login+' — '+action.label;dialog.setAttribute('aria-label',title.textContent);
            body.replaceChildren(action.form);const input=action.form.querySelector('select,input:not([type=hidden])');if(input)input.focus();
        }
        for(const action of actions){
            if(disabledReset&&action.details.dataset.userOperation==='revoke')group.append(disabledReset);
            const button=make('button','sd-button sd-button-secondary',action.label);button.type='button';
            button.addEventListener('click',()=>showForm(action,button));group.append(button);
            formActions(action.form,dialog,()=>showCard(),'Назад');action.details.remove();
        }
        card.querySelector('[data-user-fallback]')?.remove();
        group.append(cancelButton(dialog,()=>dialog.close(),'Закрыть'));card.append(group);
        const page=card.dataset.userPage, hadError=card.dataset.userError==='1';
        dialog.addEventListener('close',()=>{
            clear();
            // A direct POST error page must return via GET, not a stale POST history entry.
            if(direct&&hadError){location.replace('/admin/users?page='+encodeURIComponent(page));return;}
            if(direct)history.replaceState(null,'','/admin/users?page='+encodeURIComponent(page));
        });
        dialog.append(body);showCard(false);document.body.append(dialog);dialog.showModal();
    }
    function userTrigger(id) {
        const link=[...document.querySelectorAll('a[data-user-link]')].find(a=>a.dataset.userLink===id);
        if(link)return link;
        const heading=document.querySelector('.sd-admin-users h1');if(heading)heading.tabIndex=-1;return heading;
    }
    const directCard=document.querySelector('[data-user-card]');
    if(directCard&&!document.querySelector('dialog[open]')){
        try{userCard(directCard,userTrigger(directCard.dataset.userCard),true);}catch{/* keep ordinary inline fallback */}
    }
    for(const link of document.querySelectorAll('a[data-user-link]'))link.addEventListener('click',async e=>{
        if(e.button!==0||e.ctrlKey||e.shiftKey||e.altKey||e.metaKey)return;
        if(loading||document.querySelector('dialog[open]')){e.preventDefault();return;}
        const url=new URL(link.href);
        if(url.origin!==location.origin||url.pathname!=='/admin/users'||url.searchParams.get('id')!==link.dataset.userLink)return;
        e.preventDefault();loading=true;link.setAttribute('aria-busy','true');
        try{
            const response=await fetch(url.href,{credentials:'same-origin',cache:'no-store',redirect:'error',signal:AbortSignal.timeout(12000)});
            if(!response.ok)throw new Error('Account unavailable');
            const doc=new DOMParser().parseFromString(await response.text(),'text/html');
            const card=doc.querySelector('[data-user-card]');
            if(!card||card.dataset.userCard!==link.dataset.userLink||card.querySelector('script,dialog,iframe,object,embed'))throw new Error('Unexpected account response');
            if(!document.querySelector('dialog[open]'))userCard(document.importNode(card,true),link);
        }catch{location.assign(link.href);}
        finally{loading=false;link.removeAttribute('aria-busy');}
    });
    async function loadPage(url,kind,dialog) {
        if(url.origin!==location.origin||url.pathname!==routes[kind])throw new Error('Invalid dialog route');
        const response=await fetch(url.href,{credentials:'same-origin',cache:'no-store',redirect:'error',signal:AbortSignal.timeout(12000)});
        if(!response.ok)throw new Error('Page unavailable');
        const doc=new DOMParser().parseFromString(await response.text(),'text/html');
        const page=doc.querySelector('[data-dialog-page="'+kind+'"]');
        if(!page)throw new Error('Unexpected page');
        // Only marked application content, no executable code, navigation or nested dialogs.
        for(const node of page.querySelectorAll('script, nav, dialog, h1, .sd-dashboard-actions'))node.remove();
        const body=make('div','sd-dialog-content');
        body.append(...Array.from(page.childNodes).map(n=>document.importNode(n,true)));
        for(const form of body.querySelectorAll('form')) {
            const target=new URL(form.getAttribute('action'),location.origin);
            const expected=kind==='ticket'?'/tickets':routes[kind];
            if(target.origin!==location.origin||target.pathname!==expected)throw new Error('Unexpected form');
            formActions(form,dialog);
            if(kind==='cleanup'&&form.method.toLowerCase()==='post'){const flag=make('input');flag.type='hidden';flag.name='_dialog';flag.value='1';form.append(flag);}
            if(kind==='cleanup'&&form.method.toLowerCase()==='get')form.addEventListener('submit',async e=>{
                e.preventDefault();if(loading)return;loading=true;
                const next=new URL(routes.cleanup,location.origin);next.search=new URLSearchParams(new FormData(form));
                const submit=form.querySelector('button[type=submit]');submit.disabled=true;
                try{await loadPage(next,kind,dialog);if(dialog.open)dialog.querySelector('.sd-dialog-content')?.setAttribute('tabindex','-1');dialog.querySelector('.sd-dialog-content')?.focus();}
                catch{if(dialog.open&&dialog.isConnected)location.assign(next.href);}finally{loading=false;submit.disabled=false;}
            });
        }
        if(!body.querySelector('form'))body.append(cancelButton(dialog));
        dialog.querySelector('.sd-dialog-content')?.remove();dialog.append(body);
    }
    for(const link of document.querySelectorAll('a[data-dialog-link]'))link.addEventListener('click',async e=>{
        if(e.button!==0||e.ctrlKey||e.shiftKey||e.altKey||e.metaKey||!Object.hasOwn(routes,link.dataset.dialogLink))return;
        if(loading||document.querySelector('dialog[open]')){e.preventDefault();return;}
        e.preventDefault();loading=true;
        const kind=link.dataset.dialogLink,url=new URL(link.href),dialog=makeDialog(link.textContent.trim(),kind==='ticket'?'large':kind==='cleanup'?'wide':'compact',link,true);
        link.setAttribute('aria-busy','true');
        try{await loadPage(url,kind,dialog);if(!document.querySelector('dialog[open]')){document.body.append(dialog);dialog.showModal();}}
        catch{dialog.remove();location.assign(link.href);}
        finally{loading=false;link.removeAttribute('aria-busy');}
    });
})();
