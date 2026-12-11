<?php

declare(strict_types=1);

namespace ServiceDesk\Controllers;

use ServiceDesk\Core\View;

/** Request-local dependency graph; initialized only on the first permitted route. */
final readonly class ControllerFactory
{
    private ControllerContext $context;

    public function __construct(array $config, View $view)
    {
        $this->context = new ControllerContext($config, $view);
    }

    public function auth(): AuthController
    {
        return new AuthController($this->context);
    }

    public function dashboard(): DashboardController
    {
        return new DashboardController($this->context);
    }

    public function profile(): ProfileController
    {
        return new ProfileController($this->context);
    }

    public function security(): SecurityController
    {
        return new SecurityController($this->context);
    }

    public function admin(): AdminController
    {
        return new AdminController($this->context);
    }

    public function operations(): OperationsController
    {
        return new OperationsController($this->context);
    }

    public function ticket(): TicketController
    {
        return new TicketController($this->context);
    }
}
