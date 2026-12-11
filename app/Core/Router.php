<?php

declare(strict_types=1);

namespace ServiceDesk\Core;

use LogicException;
use ServiceDesk\Security\ApiAccess;

final class Router
{
    private array $routes = [];

    public function add(
        string $method,
        string $path,
        callable $handler
    ): void {
        $method = strtoupper($method);

        if (isset($this->routes[$path][$method])) {
            throw new LogicException(
                'Duplicate route registration.'
            );
        }

        $this->routes[$path][$method] = $handler;
    }

    public function get(
        string $path,
        callable $handler
    ): void {
        $this->add('GET', $path, $handler);
    }

    public function post(
        string $path,
        callable $handler
    ): void {
        $this->add('POST', $path, $handler);
    }

    public function dispatch(
        Request $request,
        array $config,
        callable $error
    ): Response {
        if (!in_array(
            $request->host,
            $config['allowed_hosts'],
            true
        )) {
            return $error(400);
        }

        if (
            ($config['require_https'] ?? true)
            && !$request->secure
        ) {
            return $error(403);
        }

        if (!$request->hasValidPath()) {
            return $error(400);
        }

        if (
            $request->isApi()
            && !ApiAccess::allowed(
                $request,
                $config['api'] ?? []
            )
        ) {
            return Response::json(
                ['error' => 'not_found'],
                404
            );
        }

        $routes = $this->routes[$request->path] ?? null;

        if ($routes === null) {
            return $error(404);
        }

        $method = $request->method;

        if (!isset($routes[$method])) {
            $allowed = array_keys($routes);


            return $error(405)->withHeader(
                'Allow',
                implode(', ', $allowed)
            );
        }

        $handler = $routes[$method];

        return $handler($request);
    }
}
