<?php

declare(strict_types=1);

namespace ServiceDesk\Controllers;

use ServiceDesk\Core\Request;
use ServiceDesk\Core\Response;

final readonly class DashboardController extends Controller
{
    public function home(Request $request): Response
    {
        $user = $this->currentUser($request, true);

        if ($user === null) {
            return $this->redirect('/login');
        }

        if ($this->passwordRequired($user)) {
            return $this->redirect('/profile/password');
        }

        return $this->context->view->render(
            $this->context->view->translate('dashboard.title'),
            'dashboard',
            [
                'user' => $user,
                'csrf' => $this->context->csrf->token(),
                'counts' => $this->context->tickets->summary($user)['counts'] ?? [],
            ]
        );
    }
}
