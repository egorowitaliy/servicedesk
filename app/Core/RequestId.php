<?php

declare(strict_types=1);

namespace ServiceDesk\Core;

final class RequestId
{
    public static function current(): string
    {
        static $id = null;

        return $id ??= bin2hex(random_bytes(16));
    }
}
