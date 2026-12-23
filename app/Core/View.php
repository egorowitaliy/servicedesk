<?php

declare(strict_types=1);

namespace ServiceDesk\Core;

use RuntimeException;
use Throwable;

final class View
{
    private string $theme = 'system';
    private ?array $navigation = null;

    public function setNavigation(?array $user, string $path = '/', string $csrf = ''): void
    {
        $role = $user['role'] ?? null;
        $this->navigation = in_array($role, ['user', 'operator', 'admin'], true)
            && (int)($user['must_change_password'] ?? 0) === 0
            ? ['role' => $role, 'path' => $path, 'csrf' => $csrf] : null;
    }

    public function setTheme(string $theme): void
    {
        $this->theme = in_array($theme, ['system', 'light', 'dark'], true) ? $theme : 'system';
    }

    public function __construct(
        private readonly array $config,
        private readonly array $messages
    ) {
    }

    public function translate(string $key): string
    {
        return $this->messages[$key] ?? $key;
    }

    public function render(
        string $title,
        string $template,
        array $data = [],
        int $status = 200
    ): Response {
        if (!in_array($template, [
            'message',
            'login',
            'kerberos-continue',
            'login-blocked',
            'two-factor',
            'dashboard',
            'security',
            'security-blocked',
            'profile',
            'password',
            'admin-users',
            'admin-report',
            'admin-cleanup',
            'admin-api',
            'admin-invitations',
            'admin-queues',
            'register',
            'tickets',
            'ticket-new',
            'ticket',
            'ticket-error',
        ], true)) {
            throw new RuntimeException('Unknown template.');
        }

        $config = $this->config;
        $theme = $this->theme;
        $pageTitle = $title;
        // Never show authenticated navigation on public or pending-auth pages.
        $navigation = in_array($template, ['login','login-blocked','two-factor','register','kerberos-continue'], true)
            || ($template === 'security' && !empty($data['login_enrollment']))
            || ($template === 'password' && !empty($data['required']))
            || ($template === 'dashboard' && !empty($data['user']['must_change_password']))
            ? null : $this->navigation;
        $t = fn(string $key): string => $this->translate($key);

        $level = ob_get_level();

        try {
            ob_start();

            require APP_ROOT
                . '/resources/views/' . $template . '.php';

            $pageContent = ob_get_clean();

            ob_start();

            require APP_ROOT . '/resources/views/layout.php';

            return Response::html(
                ob_get_clean(),
                $status
            );

        } catch (Throwable $error) {
            while (ob_get_level() > $level) {
                ob_end_clean();
            }

            throw $error;
        }
    }

    public function page(
        string $title,
        string $message,
        int $status = 200
    ): Response {
        return $this->render(
            $title,
            'message',
            ['message' => $message],
            $status
        );
    }

    public function error(int $status): Response
    {
        return $this->page(
            $this->messages["error.$status.title"] ?? $this->messages['error.500.title'] ?? 'Ошибка',
            $this->messages["error.$status.message"] ?? $this->messages['error.500.message'] ?? 'Не удалось обработать запрос.',
            $status
        );
    }
}
