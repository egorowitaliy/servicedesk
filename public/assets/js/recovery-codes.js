'use strict';

(() => {
    const list = document.querySelector('.sd-recovery-list');
    const status = document.getElementById('sd-copy-status');
    const copyAll = document.getElementById('sd-copy-all');

    if (!list || !status || !copyAll) {
        return;
    }

    async function copy(value) {
        try {
            await navigator.clipboard.writeText(value);
            status.textContent = 'Скопировано в буфер обмена.';
            return true;
        } catch {
            status.textContent =
                'Не удалось скопировать. Выделите код вручную.';
            return false;
        }
    }

    list.querySelectorAll('[data-copy-code]').forEach(button => {
        button.addEventListener('click', async () => {
            const row = button.closest('.sd-recovery-row');
            const value = row.querySelector('.sd-recovery-value');

            if (await copy(value.textContent.trim())) {
                button.textContent = 'Скопировано';
            }
        });
    });

    copyAll.addEventListener('click', async () => {
        const codes = Array.from(
            list.querySelectorAll('.sd-recovery-value'),
            element => element.textContent.trim()
        );

        await copy(codes.join('\n'));
    });
})();
