<?php

declare(strict_types=1);

use ServiceDesk\Controllers\ControllerFactory;
use ServiceDesk\Core\Request;
use ServiceDesk\Core\RequestId;
use ServiceDesk\Core\Response;
use ServiceDesk\Core\Router;
use ServiceDesk\Core\View;
use ServiceDesk\Security\ApiAccess;

umask(0077);

// Establish a server-generated ID even if configuration/bootstrap fails.
require_once dirname(__DIR__) . '/app/Core/RequestId.php';
$requestId = RequestId::current();
header('X-Request-ID: ' . $requestId);

try {
    require_once dirname(__DIR__) . '/app/Core/Maintenance.php';
    $maintenanceLock = \ServiceDesk\Core\Maintenance::enter(dirname(__DIR__) . '/config');
    if ($maintenanceLock === null) {
        $path = explode('?', (string) ($_SERVER['REQUEST_URI'] ?? '/'), 2)[0];
        $api = preg_match('#\A/api(?:/|\z)#i', $path) === 1;
        http_response_code($api ? 404 : 503);
        header('Cache-Control: no-store');
        header('Content-Type: ' . ($api ? 'text/plain' : 'text/html') . '; charset=UTF-8');
        if (!$api) { header('Retry-After: 120'); }
        if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'HEAD') {
            if ($api) {
                echo 'Not Found';
            } else {
                echo <<<'HTML'
<!DOCTYPE html>
<html lang="ru">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="robots" content="noindex, nofollow">
    <meta name="color-scheme" content="light dark">
    <title>Технические работы — ServiceDesk</title>
    <link rel="stylesheet" href="/assets/css/app.css">
</head>
<body>
    <main class="site-main">
        <section class="welcome" aria-labelledby="maintenance-title">
            <h1 id="maintenance-title">Ведутся технические работы</h1>
            <p>Сервис временно недоступен. Повторите попытку позже.</p>
        </section>
    </main>
</body>
</html>
HTML;
            }
        }
        return;
    }
    // A missing installation is never inferred from an empty or damaged database.
    // The setup gate precedes bootstrap but respects the existing maintenance lock.
    require_once dirname(__DIR__) . '/app/Core/WebSetup.php';
    if (\ServiceDesk\Core\WebSetup::required(dirname(__DIR__))) {
        require_once dirname(__DIR__) . '/app/autoload.php';
        \ServiceDesk\Core\WebSetup::handle(dirname(__DIR__), $_SERVER, $_POST, $_COOKIE, $_FILES);
        return;
    }

    $config = require dirname(__DIR__)
        . '/app/bootstrap.php';

    $request = Request::fromServer($_SERVER);

    $locale = $config['locale'];

    if (!preg_match(
        '/\A[a-z]{2}(?:-[A-Z]{2})?\z/',
        $locale
    )) {
        throw new RuntimeException('Invalid locale.');
    }

    $messages = require APP_ROOT
        . '/resources/lang/' . $locale . '/messages.php';

    $view = new View($config, $messages);
    if ($request->isApi()) {
        \ServiceDesk\Controllers\ApiController::dispatch($request,$config,$view,$_SERVER)->send($request->method==='HEAD');
        return;
    }
    $router = new Router();
    foreach (['GET', 'HEAD'] as $method) {
        $router->add($method, '/favicon.ico', static fn(Request $r): Response =>
            \ServiceDesk\Core\Favicon::response($config));
    }

    $controllers = null;

    // Initialize authentication only for permitted routes.
    $controller = static function () use (
        &$controllers,
        $config,
        $view
    ): ControllerFactory {
        return $controllers ??= new ControllerFactory(
            $config,
            $view
        );
    };

    $allowed = static function (
        Request $request
    ) use ($config): bool {
        $networks = $config['web_auth_allowed_networks'];

        if ($networks === null) {
            return true;
        }

        if (!is_array($networks)) {
            throw new RuntimeException(
                'Invalid web auth network configuration.'
            );
        }

        foreach ($networks as $network) {
            if (ApiAccess::contains(
                $request->ip,
                $network
            )) {
                return true;
            }
        }

        return false;
    };

    $router->get(
        '/',
        static fn(Request $r): Response =>
            $allowed($r)
                ? $controller()->dashboard()->home($r)
                : $view->page(
                    $view->translate('home.title'),
                    $view->translate('home.message')
                )
    );

    $router->get(
        '/login',
        static fn(Request $r): Response =>
            $allowed($r)
                ? $controller()->auth()->showLogin($r, $r->isDirectSsoNavigation($_SERVER))
                : $view->error(404)
    );

    $router->post(
        '/login',
        static fn(Request $r): Response =>
            $allowed($r)
                ? $controller()->auth()->login($r, $_POST)
                : $view->error(404)
    );

    $router->post('/login/kerberos/start',static fn(Request $r):Response=>
        $allowed($r)?$controller()->auth()->kerberosStart($r,$_POST):$view->error(404));
    $router->get('/login/kerberos',static fn(Request $r):Response=>
        $allowed($r)?$controller()->auth()->kerberos($r,$_SERVER['HTTP_AUTHORIZATION']??null):$view->error(404));

    $router->get(
        '/login/totp',
        static fn(Request $r): Response =>
            $allowed($r)
                ? $controller()->auth()->challenge($r)
                : $view->error(404)
    );

    $router->post(
        '/login/totp',
        static fn(Request $r): Response =>
            $allowed($r)
                ? $controller()->auth()->challenge($r, $_POST)
                : $view->error(404)
    );

    $router->get(
        '/security',
        static fn(Request $r): Response =>
            $allowed($r)
                ? $controller()->security()->security($r)
                : $view->error(404)
    );

    foreach (['start', 'confirm', 'cancel'] as $action) {
        $router->post(
            '/security/totp/' . $action,
            static fn(Request $r): Response =>
                $allowed($r)
                    ? $controller()->security()->securityAction(
                        $r, $_POST, $action
                    )
                    : $view->error(404)
        );
    }

    $router->post(
        '/security/totp/manage',
        static fn(Request $r): Response =>
            $allowed($r)
                ? $controller()->security()->manageTotp($r, $_POST)
                : $view->error(404)
    );

    // Safe navigation after refreshing a profile action.
    foreach (['start', 'confirm', 'cancel', 'manage'] as $action) {
        $router->get(
            '/security/totp/' . $action,
            static fn(Request $r): Response =>
                $allowed($r)
                    ? Response::html('', 303)
                        ->withHeader('Location', '/security')
                    : $view->error(404)
        );
    }

    foreach (['/profile' => ['profile', 'profile'], '/profile/password' => ['security', 'password']] as $path => [$group, $method]) {
        $router->get($path, static fn(Request $r): Response =>
            $allowed($r) ? $controller()->$group()->$method($r) : $view->error(404));
        $router->post($path, static fn(Request $r): Response =>
            $allowed($r) ? $controller()->$group()->$method($r, $_POST) : $view->error(404));
    }

    foreach (['audit','statistics','maintenance'] as $kind) {
        $router->get('/admin/'.$kind, static fn(Request $r): Response =>
            $allowed($r) ? $controller()->operations()->adminReport($r,$kind,$_GET) : $view->error(404));
    }

    $router->get('/admin/api', static fn(Request $r): Response =>
        $allowed($r) ? $controller()->operations()->adminApi($r) : $view->error(404));
    $router->post('/admin/api', static fn(Request $r): Response =>
        $allowed($r) ? $controller()->operations()->adminApi($r,$_POST) : $view->error(404));

    $router->get('/admin/cleanup', static fn(Request $r): Response =>
        $allowed($r) ? $controller()->operations()->adminCleanup($r,$_GET) : $view->error(404));
    $router->post('/admin/cleanup', static fn(Request $r): Response =>
        $allowed($r) ? $controller()->operations()->adminCleanup($r,[],$_POST) : $view->error(404));

    $router->get('/admin/users', static fn(Request $r): Response =>
        $allowed($r) ? $controller()->admin()->adminUsers($r, $_GET) : $view->error(404));
    $router->post('/admin/users', static fn(Request $r): Response =>
        $allowed($r) ? $controller()->admin()->adminUsers($r, $_GET, $_POST) : $view->error(404));

    $router->get('/tickets', static fn(Request $r): Response =>
        $allowed($r) ? $controller()->ticket()->tickets($r, $_GET) : $view->error(404));
    $oversizePost = static function (): bool {
        $limit=ini_parse_quantity((string)ini_get('post_max_size'));
        return $limit>0 && (int)($_SERVER['CONTENT_LENGTH']??0)>$limit;
    };
    $router->post('/tickets', static fn(Request $r): Response =>
        $allowed($r) ? ($oversizePost() ? $view->error(413) : $controller()->ticket()->tickets($r, [], $_POST, $_FILES)) : $view->error(404));
    $router->get('/tickets/new', static fn(Request $r): Response =>
        $allowed($r) ? $controller()->ticket()->newTicket($r) : $view->error(404));
    $router->get('/tickets/view', static fn(Request $r): Response =>
        $allowed($r) ? $controller()->ticket()->ticket($r, $_GET) : $view->error(404));
    $router->post('/tickets/view', static fn(Request $r): Response =>
        $allowed($r) ? $controller()->ticket()->ticket($r, [], $_POST) : $view->error(404));

    $router->get('/tickets/attachment', static fn(Request $r): Response =>
        $allowed($r) ? $controller()->ticket()->downloadAttachment($r,$_GET) : $view->error(404));
    $router->get('/tickets/summary', static fn(Request $r): Response =>
        $allowed($r) ? $controller()->ticket()->ticketSummary($r) : Response::json(['status'=>'missing'],404));
    $router->get('/tickets/conversation', static fn(Request $r): Response =>
        $allowed($r) ? $controller()->ticket()->conversation($r,$_GET) : Response::json(['status'=>'missing'],404));
    $router->post('/tickets/read', static fn(Request $r): Response =>
        $allowed($r) ? $controller()->ticket()->conversation($r,[],$_POST) : Response::json(['status'=>'missing'],404));
    $router->post('/tickets/reply', static fn(Request $r): Response =>
        $allowed($r) ? ($oversizePost() ? Response::json(['status'=>'attachment_invalid'],413) : $controller()->ticket()->conversation($r,[],$_POST,true,$_FILES)) : Response::json(['status'=>'missing'],404));

    $router->get('/admin/queues', static fn(Request $r): Response =>
        $allowed($r) ? $controller()->admin()->adminQueues($r, $_GET) : $view->error(404));
    $router->post('/admin/queues', static fn(Request $r): Response =>
        $allowed($r) ? $controller()->admin()->adminQueues($r, $_GET, $_POST) : $view->error(404));

    $router->get('/admin/invitations', static fn(Request $r): Response =>
        $allowed($r) ? $controller()->admin()->adminInvitations($r, $_GET) : $view->error(404));
    $router->post('/admin/invitations', static fn(Request $r): Response =>
        $allowed($r) ? $controller()->admin()->adminInvitations($r, $_GET, $_POST) : $view->error(404));
    $router->get('/register', static fn(Request $r): Response =>
        $allowed($r) ? $controller()->auth()->register($r) : $view->error(404));
    $router->post('/register', static fn(Request $r): Response =>
        $allowed($r) ? $controller()->auth()->register($r, $_POST) : $view->error(404));

    $router->post(
        '/logout',
        static fn(Request $r): Response =>
            $allowed($r)
                ? $controller()->auth()->logout($_POST)
                : $view->error(404)
    );

    $response = $router->dispatch(
        $request,
        $config,
        [$view, 'error']
    );

    if (
        session_status() === PHP_SESSION_ACTIVE
        && !session_write_close()
    ) {
        throw new RuntimeException(
            'Cannot save session.'
        );
    }

    $response->send(
        $request->method === 'HEAD'
    );

} catch (Throwable $error) {
    error_log(sprintf(
        '[ServiceDesk] Unhandled %s in %s:%d request_id=%s',
        get_class($error),
        basename($error->getFile()),
        $error->getLine(),
        $requestId
    ));

    $busy = $error instanceof PDOException && in_array(((int)($error->errorInfo[1]??0))&255,[5,6],true);
    if (isset($request) && $request->isApi() && class_exists(\ServiceDesk\Controllers\ApiController::class)) {
        $response=\ServiceDesk\Controllers\ApiController::error($busy?'busy':'internal_error',$busy?503:500);
        if($busy)$response=$response->withHeader('Retry-After','1');
        $response->send($request->method==='HEAD');return;
    }
    http_response_code($busy ? 503 : 500);
    if ($busy) header('Retry-After: 1');

    header('Content-Type: text/plain; charset=utf-8');
    header('Cache-Control: no-store');

    if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'HEAD') {
        echo ($busy ? 'Service temporarily busy. Request ID: ' : 'Internal Server Error. Request ID: ') . $requestId;
    }
}
