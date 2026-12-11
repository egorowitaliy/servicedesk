<?php

declare(strict_types=1);

use ServiceDesk\Core\RequestId;
use ServiceDesk\Database\Database;
use ServiceDesk\Database\Migrator;
use ServiceDesk\Repositories\UserRepository;
use ServiceDesk\Security\SecretCipher;
use ServiceDesk\Services\TwoFactorService;

if (PHP_SAPI !== 'cli') {
    http_response_code(404);
    exit(1);
}

umask(0077);

try {
    if (
        $argc !== 3
        || $argv[2] !== '--confirm'
    ) {
        fwrite(
            STDERR,
            "Usage: php bin/reset-totp.php LOGIN --confirm\n"
        );

        exit(2);
    }

    $config = require dirname(__DIR__)
        . '/app/bootstrap.php';

    $login = strtolower(trim($argv[1]));

    if (!UserRepository::validLogin($login)) {
        throw new RuntimeException('Invalid login.');
    }

    $pdo = Database::connect(
        $config['database']
    );

    $migrator = new Migrator(
        $pdo,
        APP_ROOT . '/database/migrations'
    );

    if (in_array(
        'pending',
        $migrator->status(),
        true
    )) {
        throw new RuntimeException(
            'Pending database migrations.'
        );
    }

    $users = new UserRepository($pdo);

    $user = $users->findForLogin($login);

    if ($user === null) {
        throw new RuntimeException('User not found.');
    }

    if ((int) $user['is_active'] !== 1) {
        throw new RuntimeException(
            'Account is disabled.'
        );
    }

    $id = (int) $user['id'];
    $version = (int) $user['auth_version'];

    // Forced reset does not decrypt the old secret.
    // It must work even if the original key is lost.
    $service = new TwoFactorService(
        $pdo,
        new SecretCipher(random_bytes(32))
    );

    $result = $service->forceReset(
        $id, $version
    );

    if ($result === null) {
        echo "No TOTP registration changed.", PHP_EOL;

        exit(0);
    }

    $line = sprintf(
        "%s TOTP_RESET_CLI user_id=%d auth_version=%d request_id=%s\n",
        gmdate('Y-m-d\TH:i:s\Z'),
        $id,
        $result['auth_version'],
        RequestId::current()
    );

    $written = file_put_contents(
        APP_ROOT . '/storage/logs/security-maintenance.log',
        $line,
        FILE_APPEND | LOCK_EX
    );

    echo "TOTP reset successfully.", PHP_EOL;
    echo "User ID: ", $id, PHP_EOL;
    echo "Login: ", $user['login'], PHP_EOL;
    echo "New auth version: ",
        $result['auth_version'], PHP_EOL;
    echo "Previous sessions revoked.", PHP_EOL;
    echo "Previous recovery codes removed.", PHP_EOL;

    if ($written !== strlen($line)) {
        fwrite(
            STDERR,
            "WARNING: reset completed, but audit log write failed.\n"
        );
    }

} catch (Throwable $error) {
    fwrite(
        STDERR,
        "ERROR: " . $error->getMessage() . PHP_EOL
    );

    exit(1);
}
