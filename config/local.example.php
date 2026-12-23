<?php

declare(strict_types=1);

return [
    // Включать только при обработке и сокрытии заголовка событий доверенным прокси.
    'edge_ban_events' => false,

    'title' => 'Техническая поддержка',
    'organization' => 'Название организации',
    'timezone' => 'UTC',
    'locale' => 'ru',
    // Необязательная квадратная PNG-иконка (16–256 пикселей, до 256 КиБ), Base64.
    'favicon_png_base64' => null,
    // Вывод той же иконки в заголовке.
    'header_brand_icon' => false,
    'header_show_organization' => false,
    // Фиксированные палитры оформления.
    'appearance_palette' => 'slate', // slate | graphite

    'allowed_hosts' => [
        'localhost',
    ],

    'require_https' => true,

    'attachments' => [
        'enabled' => false,
        // Форматы: png, jpg, jpeg, pdf. Согласуйте ограничения с PHP и Nginx.
        // 'allowed_extensions' => ['png', 'jpg', 'jpeg', 'pdf'],
        // 'max_files' => 5,
        // 'max_file_bytes' => 10 * 1024 * 1024,
        // 'max_message_bytes' => 30 * 1024 * 1024,
        // 'quota_bytes' => 3 * 1024 * 1024 * 1024,
    ],

    'registration_security' => [
        'max_attempts' => 10,
        'window_seconds' => 900,
    ],

    'two_factor' => [
        // disabled, optional, required; required_roles действует только в режиме required.
        'mode' => 'optional',
        'required_roles' => ['admin'],
        'skip_trusted_networks' => false,
        'trusted_networks' => [],
    ],

    // Необязательная интеграция Active Directory. Только корневой конфиг.
    // Полный пример и ограничения: docs/ACTIVE-DIRECTORY.md.
    'ad' => [
        'enabled' => false,
        'password_login_enabled' => false,
        // SSO: separate opt-in, exact internal host and random 32-hex generation.
        'kerberos_enabled' => false,
        'kerberos_host' => '',
        'kerberos_generation' => '',
    ],

    // null разрешает вход с любого адреса; при необходимости задайте список CIDR.
    'web_auth_allowed_networks' => null,

];
