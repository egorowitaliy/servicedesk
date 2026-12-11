'use strict';

const countdown = document.querySelector('[data-retry-seconds]');

if (countdown) {
    const seconds = Number(countdown.dataset.retrySeconds);

    if (Number.isFinite(seconds) && seconds >= 0) {
        const deadline = performance.now() + seconds * 1000;

        let timer = null;

        const update = () => {
            const remaining = Math.max(
                0,
                Math.ceil((deadline - performance.now()) / 1000)
            );

            const minutes = Math.floor(remaining / 60);
            const rest = remaining % 60;

            countdown.textContent =
                String(minutes).padStart(2, '0') + ':' +
                String(rest).padStart(2, '0');

            if (remaining === 0) {
                if (timer !== null) {
                    clearInterval(timer);
                }

                window.location.replace('/login');
            }
        };

        timer = window.setInterval(update, 1000);

        update();
    }
}

// Invitation credentials travel in a fragment, never a request URL.
const invitationToken = document.querySelector('[data-invitation-token]');
if (invitationToken && window.location.hash) {
    const match = /^#token=([a-f0-9]{64})$/.exec(window.location.hash);
    history.replaceState(null, '', '/register');
    if (match) {
        invitationToken.value = match[1];
        const field = invitationToken.closest('[data-invitation-field]');
        if (field) field.hidden = true;
    }
}

// A browser can detect a multipart set truncated before PHP exposes $_FILES.
document.addEventListener('formdata', event => {
    const form = event.target;
    if (!(form instanceof HTMLFormElement) || !form.matches('.sd-ticket-create')) return;
    const files = form.querySelector('input[type=file]');
    event.formData.set('upload_count', String(files?.files.length || 0));
}, true);
