<?php

declare(strict_types=1);

use ServiceDesk\Database\Database;
use ServiceDesk\Security\LimitCleanup;

if (PHP_SAPI !== 'cli') {
    http_response_code(404);
    exit(1);
}

umask(0077);

if (
    $argc !== 2
    || !in_array(
        $argv[1],
        ['--dry-run', '--apply'],
        true
    )
) {
    fwrite(
        STDERR,
        "Usage: php bin/cleanup-security.php "
        . "--dry-run|--apply\n"
    );

    exit(2);
}

try {
    $config = require dirname(__DIR__)
        . '/app/bootstrap.php';

    $pdo = Database::connect($config['database']);

    $dryRun = $argv[1] === '--dry-run';

    $result = (new LimitCleanup($pdo))->run(
        dryRun: $dryRun
    );

    echo $dryRun
        ? "Mode: DRY RUN\n"
        : "Mode: APPLY\n";

    foreach ($result as $table => $count) {
        printf("%s: %d\n", $table, $count);
    }

    printf(
        "Total %s: %d\n",
        $dryRun ? 'eligible' : 'removed',
        array_sum($result)
    );

} catch (Throwable $error) {
    fwrite(
        STDERR,
        'Security cleanup failed: '
        . $error::class
        . PHP_EOL
    );

    exit(1);
}
