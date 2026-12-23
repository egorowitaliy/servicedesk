<?php

declare(strict_types=1);

return [
    // Trusted reverse proxy integration.
    'edge_ban_events' => false,
    'ad' => [
        'enabled'=>false, 'password_login_enabled'=>false,
        'kerberos_enabled'=>false, 'kerberos_host'=>'', 'kerberos_generation'=>'',
        'servers'=>[], 'realm'=>'', 'base_dn'=>'', 'domain_guid'=>'',
        'allowed_group_guid'=>'', 'bind_identity'=>'', 'bind_password_file'=>'', 'ca_file'=>'',
        'allowed_hosts'=>[], 'allowed_networks'=>[], 'connect_timeout'=>3, 'search_timeout'=>5,
    ],

    'title' => 'Техническая поддержка',
    'organization' => '',
    'timezone' => 'UTC',
    'locale' => 'ru',
    // Optional square PNG (16–256 px, max 256 KiB), base64 encoded.
    'favicon_png_base64' => null,
    // Optionally show the same validated local icon in the header.
    'header_brand_icon' => false,
    'header_show_organization' => false,
    // Fixed CSS palettes; never accepts arbitrary CSS.
    'appearance_palette' => 'slate', // slate | graphite

    'allowed_hosts' => [
        'localhost',
    ],

    'require_https' => true,

    'developer_name' => 'Егоров В. С.',
    'developer_url' => 'https://e-v-s.ru',
    'developer_telegram' => 'https://t.me/egorowitaliy',

    'database' => [
        'path' => 'storage/database/servicedesk.sqlite',
        'journal_mode' => 'DELETE',
        'busy_timeout_ms' => 5000,
    ],

    'attachments' => [
        'enabled' => false,
        'allowed_extensions' => ['png', 'jpg', 'jpeg', 'pdf'],
        'max_files' => 5,
        'max_file_bytes' => 10 * 1024 * 1024,
        'max_message_bytes' => 30 * 1024 * 1024,
        'quota_bytes' => 3 * 1024 * 1024 * 1024,
    ],

    'session_security' => [
        'idle_timeout' => 3600,
        'absolute_timeout' => 43200,
    ],

    'password_security' => [
        'min_length' => 8,
        'max_bytes' => 256,
        'memory_cost' => 32768,
        'time_cost' => 3,
        'threads' => 1,
    ],

    'login_security' => [
        'account_max_failures' => 10,
        'account_window_seconds' => 900,
        'account_ban_seconds' => 300,
        'max_failures' => 3,
        'window_seconds' => 900,
        'ban_seconds' => 900,
    ],

    'registration_security' => [
        'max_attempts' => 10,
        'window_seconds' => 900,
    ],

    'two_factor' => [
        'mode' => 'optional',
        'required_roles' => ['admin'],
        'skip_trusted_networks' => false,
        'trusted_networks' => [],
        'challenge_timeout' => 300,
        'attempt_window_seconds' => 900,
        'ip_max_failures' => 3,
        'ip_ban_seconds' => 900,
        'profile_max_failures' => 5,
        'profile_window_seconds' => 900,
        'profile_ban_seconds' => 300,
        'account_max_failures' => 5,
        'account_ban_seconds' => 300,
    ],

    'web_auth_allowed_networks' => null,

    'api' => [
        'enabled' => false,
        'skip_trusted_networks' => true,
        'allowed_hosts' => [],
        'allowed_networks' => [],
    ],
];
