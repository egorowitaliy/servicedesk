<?php

declare(strict_types=1);

namespace ServiceDesk\Controllers;

use ServiceDesk\Core\Request;
use ServiceDesk\Core\Response;

abstract readonly class Controller
{
    public function __construct(protected ControllerContext $context) {}

    protected function redirect(string $path): Response
    {
        return Response::html('', 303)
            ->withHeader('Location', $path);
    }

    protected function currentUser(Request $request, bool $activity = false): ?array
    {
        $this->context->view->setNavigation(null);
        $identity = $this->context->session->identity();

        if ($identity === null) {
            return null;
        }

        $user = $this->context->auth->currentUser($identity,$request);

        $enabled = $user === null
            ? null
            : $this->context->twoFactor->isEnabled(
                (int) $user['id'],
                (int) $user['auth_version']
            );

        if (
            $user === null
            || $enabled === null
            || !$this->context->trust->permits(
                $user,
                $enabled,
                $request->host,
                $request->ip
            )
        ) {
            $this->context->session->logout();

            return null;
        }

        $this->context->view->setTheme($user['theme']);
        $this->context->view->setNavigation($user, $request->path, $this->context->csrf->token());

        if ($activity) {
            $this->context->session->touch();
        }

        return $user;
    }

    // All future business routes must use this restriction as well as
    // checking currentUser(). A temporary password grants no business access.
    protected function passwordRequired(array $user): bool
    {
        return (int) $user['must_change_password'] === 1;
    }
}
