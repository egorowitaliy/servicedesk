<?php

declare(strict_types=1);

namespace ServiceDesk\Core;

final class Maintenance
{
    // The configuration directory is root-owned. All HTTP workers hold this
    // shared lock until the request (including response/session write) finishes.
    public static function enter(string $directory): mixed
    {
        $flag = $directory . '/maintenance.flag';
        clearstatcache(true, $flag);
        if (file_exists($flag) || is_link($flag)) {
            return null;
        }
        $lock = fopen($directory, 'r');
        if ($lock === false) {
            throw new \RuntimeException('Maintenance lock unavailable.');
        }
        if (!flock($lock, LOCK_SH | LOCK_NB)) {
            fclose($lock);
            return null;
        }
        clearstatcache(true, $flag);
        if (file_exists($flag) || is_link($flag)) {
            fclose($lock);
            return null;
        }
        return $lock;
    }
}
