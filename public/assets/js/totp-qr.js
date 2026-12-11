'use strict';

(() => {
    const canvas = document.querySelector(
        'canvas[data-otpauth]'
    );

    if (!canvas || typeof window.qrcode !== 'function') {
        return;
    }

    try {
        const uri = canvas.dataset.otpauth;

        if (!uri || !uri.startsWith('otpauth://totp/')) {
            return;
        }

        const qr = window.qrcode(0, 'M');

        qr.addData(uri, 'Byte');
        qr.make();

        const modules = qr.getModuleCount();
        const scale = 5;
        const quietZone = 4;
        const size = (modules + quietZone * 2) * scale;

        canvas.width = size;
        canvas.height = size;

        const ctx = canvas.getContext('2d');

        if (!ctx) {
            return;
        }

        ctx.fillStyle = '#ffffff';
        ctx.fillRect(0, 0, size, size);

        ctx.fillStyle = '#000000';

        for (let row = 0; row < modules; row++) {
            for (let col = 0; col < modules; col++) {
                if (qr.isDark(row, col)) {
                    ctx.fillRect(
                        (col + quietZone) * scale,
                        (row + quietZone) * scale,
                        scale,
                        scale
                    );
                }
            }
        }

        canvas.removeAttribute('data-otpauth');
        canvas.hidden = false;

    } catch {
        // Manual setup remains available.
    }
})();
