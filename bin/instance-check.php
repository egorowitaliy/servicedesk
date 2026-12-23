<?php

declare(strict_types=1);

if (PHP_SAPI !== 'cli') { http_response_code(404); return; }
final class InstanceCheckError extends RuntimeException {}
try {
    if (PHP_VERSION_ID < 80400) { throw new InstanceCheckError('PHP 8.4+ required.'); }
    if (!extension_loaded('tokenizer') || !function_exists('token_get_all')) { throw new InstanceCheckError('Missing PHP CLI dependency: tokenizer (token_get_all).'); }
    foreach (['pdo_sqlite','mbstring','sodium','openssl','session','fileinfo','filter','ctype'] as $extension) {
        if (!extension_loaded($extension)) { throw new InstanceCheckError('Missing PHP extension: '.$extension); }
    }
    if (!defined('PASSWORD_ARGON2ID')) { throw new InstanceCheckError('Argon2id unavailable.'); }
    $db = new PDO('sqlite::memory:', null, null, [PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION]);
    if (version_compare((string)$db->query('SELECT sqlite_version()')->fetchColumn(), '3.37.0','<')) {
        throw new InstanceCheckError('SQLite 3.37+ required (STRICT tables).');
    }
    echo "PASS: PHP dependencies, Argon2id and SQLite\n";
    if (($argv[1] ?? '') === 'preflight') { exit(0); }
    if (!in_array(($argv[1] ?? ''),['config','check','upload-limits'],true)) { throw new InstanceCheckError('Use preflight, config, check or upload-limits.'); }
    $c = require dirname(__DIR__).'/app/bootstrap.php';
    if ($argv[1] === 'upload-limits') {
        ServiceDesk\Core\Configuration::validate($c);
        $store = new ServiceDesk\Services\AttachmentStore(APP_ROOT.'/storage/attachments',$c['attachments']);
        $configured=$store->options(); $effective=$store->uploadOptions();
        echo 'Configured: ',json_encode($configured,JSON_THROW_ON_ERROR),PHP_EOL;
        echo 'Effective for this PHP process: ',json_encode($effective,JSON_THROW_ON_ERROR),PHP_EOL;
        if ($configured!==$effective) throw new InstanceCheckError('PHP upload limits reduce configured application limits. Check the actual FPM pool.');
        echo "PASS: PHP upload limits match configured application limits\n";
        exit(0);
    }
    ServiceDesk\Core\Configuration::validatePortable($c);
    foreach (['database','attachments','logs','sessions','tmp','cache/login-locks','cache/two-factor-locks','branding'] as $dir) {
        if (!is_dir(APP_ROOT.'/storage/'.$dir) || !is_writable(APP_ROOT.'/storage/'.$dir)) {
            throw new InstanceCheckError('Runtime directory unavailable: '.$dir);
        }
    }
    if (is_writable(APP_ROOT.'/config') || is_writable(APP_ROOT.'/public') || is_readable(APP_ROOT.'/storage/backups')) {
        throw new InstanceCheckError('Unsafe ownership or backup access. Run as the PHP service user.');
    }
    $cipher = ServiceDesk\Security\SecretCipher::fromFile(APP_ROOT.'/config/totp.key');
    if ($argv[1] === 'config') { echo "PASS: config, runtime directories and key\n"; exit(0); }
    $db = ServiceDesk\Database\Database::connect($c['database']);
    ServiceDesk\Services\InvitationService::readMaxDays($db);
    ServiceDesk\Services\ApiSettings::readFrom($db);
    $m = new ServiceDesk\Database\Migrator($db,APP_ROOT.'/database/migrations');
    if (in_array('pending',$m->status(),true) || $db->query('PRAGMA integrity_check')->fetchAll(PDO::FETCH_COLUMN)!==['ok'] || $db->query('PRAGMA foreign_key_check')->fetchAll()) {
        throw new InstanceCheckError('Database verification failed.');
    }
    if (!(int)$db->query("SELECT count(*) FROM users WHERE role='admin' AND is_active=1 AND password_hash<>'!ad-managed'")->fetchColumn()) {
        throw new InstanceCheckError('No active administrator.');
    }
    if ($db->query("SELECT 1 FROM ad_identities a JOIN users u ON a.user_id=u.id WHERE u.password_hash<>'!ad-managed' OR u.must_change_password<>0 LIMIT 1")->fetchColumn() || $db->query("SELECT 1 FROM users u WHERE u.password_hash='!ad-managed' AND NOT EXISTS (SELECT 1 FROM ad_identities a WHERE a.user_id=u.id) LIMIT 1")->fetchColumn()) throw new InstanceCheckError('Invalid AD identity state.');
    foreach ($db->query('SELECT domain_guid,object_guid,directory_login,credential_epoch,directory_denied FROM ad_identities') as $row) {
        if ((!is_int($row['directory_denied']) || $row['directory_denied']<0) || !ServiceDesk\Security\AdConfig::guid($row['domain_guid']) || !ServiceDesk\Security\AdConfig::guid($row['object_guid']) || !preg_match('/\A[1-9][0-9]{0,18}\z/',$row['credential_epoch']) || substr_count($row['directory_login'],'@')!==1 || preg_match('/[\x00-\x1f\x7f]/',$row['directory_login'])) throw new InstanceCheckError('Invalid AD identity metadata.');
    }
    $count=0;
    foreach ($db->query('SELECT user_id,secret_ciphertext FROM user_totp') as $row) {
        $secret=$cipher->decrypt($row['secret_ciphertext'],(int)$row['user_id']);
        sodium_memzero($secret); $count++;
    }
    echo "PASS: local configuration, permissions, DB, active administrator, TOTP secrets: $count\n";
} catch (Throwable $e) {
    // Never print exception details from local PHP config or PDO containing secrets.
    fwrite(STDERR, 'ERROR: '.($e instanceof InstanceCheckError ? $e->getMessage() : 'Instance verification failed.').PHP_EOL);
    exit(1);
}
