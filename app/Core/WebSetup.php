<?php

declare(strict_types=1);
namespace ServiceDesk\Core;

use PDO;
use RuntimeException;
use ServiceDesk\Database\{Database, Migrator};
use ServiceDesk\Security\{Passwords, SecretCipher};
use ServiceDesk\Services\{AttachmentStore, FirstAdministrator};
use Throwable;

/** First installation only. No privileged operations, OS edits, or existing DB writes. */
final class WebSetup
{
    private const COOKIE = '__Host-SDSetup';
    private const DB = '/storage/database/servicedesk.sqlite';
    private const STAGE = '/storage/setup/pending';

    private static function present(string $path): bool
    {
        clearstatcache(true, $path);
        return file_exists($path) || is_link($path);
    }

    public static function required(string $root): bool
    {
        if (!is_file($root.'/config/local.php') || is_link($root.'/config/local.php')
            || self::present($root.'/config/setup.token')) return true;
        // Catch premature removal of the token during the two-phase web installation.
        if (self::present($root.self::STAGE)) {
            foreach (['local.php','totp.key'] as $name) {
                $path=$root.'/config/'.$name;
                $s=@lstat($path);
                if ($s===false || ($s['mode'] & 0170000)!==0100000 || $s['uid']!==0 || $s['gid']!==33
                    || ($s['mode'] & 0777)!==0640 || is_writable($path)) return true;
            }
        }
        return false;
    }

    private static function ensure(bool $ok, string $message): void
    {
        if (!$ok) throw new RuntimeException($message);
    }

    private static function directory(string $path, int $uid, bool $write): bool
    {
        clearstatcache(true, $path);
        $s = @lstat($path);
        return $s !== false && ($s['mode'] & 0170000) === 0040000
            && $s['uid'] === $uid && ($s['mode'] & 0022) === 0
            && ($write ? ($s['gid'] === 33 && is_writable($path) && ($s['mode'] & 0777) === 0700) : !is_writable($path));
    }

    private static function token(string $root): ?array
    {
        $path = $root.'/config/setup.token';
        clearstatcache(true, $path);
        $s = @lstat($path);
        if ($s === false || ($s['mode'] & 0170000) !== 0100000 || $s['uid'] !== 0
            || $s['gid'] !== 33 || ($s['mode'] & 0777) !== 0640 || $s['nlink'] !== 1
            || $s['size'] > 320 || !self::directory($root.'/config', 0, false)) return null;
        $text = @file_get_contents($path, false, null, 0, 321);
        if (!is_string($text) || !preg_match('/\A([a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?)\r?\n([a-f0-9]{64})\r?\n?\z/D', $text, $m)) return null;
        return [$m[1], $m[2]];
    }

    private static function cleanTarget(string $root): bool
    {
        foreach (['/config/local.php','/config/totp.key',self::DB,self::DB.'-journal',self::DB.'-wal',self::DB.'-shm',self::STAGE] as $path) {
            if (self::present($root.$path)) return false;
        }
        return true;
    }

    private static function ready(string $root): bool
    {
        $marker=$root.self::STAGE.'/ready';
        return is_file($marker) && !is_link($marker) && is_file($root.self::DB) && !is_link($root.self::DB)
            && file_get_contents($marker, false, null, 0, 8)==="ready\n";
    }

    /** Same st_dev is insufficient for separate bind mounts. Probe the actual link operation. */
    private static function canPublishDatabase(string $root):bool
    {
        $name='.sd-link-probe-'.bin2hex(random_bytes(16));
        $src=$root.'/storage/setup/'.$name;$dst=$root.'/storage/database/'.$name;
        $f=@fopen($src,'x+b');if($f===false)return false;
        $linked=false;$clean=true;
        try{
            if(!@chmod($src,0600))return false;
            $linked=@link($src,$dst);
        }finally{
            fclose($f);
            if($linked&&!@unlink($dst))$clean=false;
            if(!@unlink($src))$clean=false;
        }
        return $linked&&$clean;
    }
    private static function preflight(string $root): array
    {
        $checks=[];
        $checks['PHP 8.4 и необходимые расширения']=PHP_VERSION_ID>=80400 && defined('PASSWORD_ARGON2ID');
        foreach (['pdo_sqlite','mbstring','sodium','openssl','session','fileinfo','filter','ctype'] as $ext) {
            $checks['PHP: '.$ext]=extension_loaded($ext);
        }
        $checks['SQLite 3.37+']=false;
        if (extension_loaded('pdo_sqlite')) {
            try {
                $db=new PDO('sqlite::memory:',null,null,[PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION]);
                $checks['SQLite 3.37+']=version_compare((string)$db->query('SELECT sqlite_version()')->fetchColumn(),'3.37.0','>=');
            } catch (Throwable) {}
        }
        $checks['Защищённые каталоги приложения']=true;
        foreach (['','/app','/bin','/config','/database','/database/migrations','/public','/resources','/storage'] as $dir) {
            if (!self::directory($root.$dir,0,false)) $checks['Защищённые каталоги приложения']=false;
        }
        if ($checks['Защищённые каталоги приложения']) {
            foreach (['app','bin','config','database','public','resources'] as $dir) {
                foreach (new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($root.'/'.$dir,\FilesystemIterator::SKIP_DOTS),\RecursiveIteratorIterator::SELF_FIRST) as $entry) {
                    $path=$entry->getPathname(); $st=@lstat($path);
                    // The CLI maintenance controller deliberately keeps a root-only lock.
                    // It is not application code and PHP must not need to read it.
                    if ($path===$root.'/config/.maintenance-control.lock') {
                        if ($st!==false && ($st['mode'] & 0170000)===0100000 && $st['uid']===0
                            && ($st['mode'] & 0777)===0600 && $st['nlink']===1 && !is_writable($path)) continue;
                        $checks['Защищённые каталоги приложения']=false;break 2;
                    }
                    if ($st===false || $entry->isLink() || (!$entry->isFile() && !$entry->isDir()) || $st['uid']!==0 || ($st['mode'] & 0022)!==0 || !is_readable($path) || is_writable($path)) {
                        $checks['Защищённые каталоги приложения']=false;break 2;
                    }
                }
            }
        }
        $checks['Изолированные рабочие каталоги']=true;
        foreach (['database','attachments','logs','sessions','tmp','cache','cache/login-locks','cache/two-factor-locks','branding','setup'] as $dir) {
            if (!self::directory($root.'/storage/'.$dir,33,true)) $checks['Изолированные рабочие каталоги']=false;
        }
        $checks['Закрытый каталог резервных копий']=is_dir($root.'/storage/backups') && !is_link($root.'/storage/backups') && !is_readable($root.'/storage/backups');
        $a=@stat($root.'/storage/setup'); $b=@stat($root.'/storage/database');
        $checks['Возможность публикации БД (общий mount, hard link)']=$checks['Изолированные рабочие каталоги'] && $a!==false && $b!==false && $a['dev']===$b['dev'] && self::canPublishDatabase($root);
        $space=@disk_free_space($root.'/storage');
        $checks['Свободное место (64 МиБ)']=$space!==false && $space>=64*1024*1024;
        return $checks;
    }

    private static function str(array $form,string $name,int $limit): string
    {
        $value=$form[$name]??null;
        if (!is_string($value)||strlen($value)>$limit||str_contains($value,"\0")) throw new \InvalidArgumentException('Некорректные поля формы.');
        return $value;
    }

    private static function text(string $value,int $max,bool $empty=false): string
    {
        $value=trim($value);
        if (!mb_check_encoding($value,'UTF-8') || mb_strlen($value,'UTF-8')>$max || (!$empty && $value==='') || preg_match('/[\x00-\x1f\x7f]/',$value)) {
            throw new \InvalidArgumentException('Проверьте название и ФИО.');
        }
        return $value;
    }

    private static function write(string $path,string $data): void
    {
        $f=fopen($path,'xb');
        self::ensure(is_resource($f),'Cannot create staged file');
        try {
            self::ensure(chmod($path,0600) && fwrite($f,$data)===strlen($data) && fflush($f) && fsync($f),'Cannot persist staged file');
        } finally { fclose($f); }
    }

    private static function syncDirectory(string $path): void
    {
        $dir=fopen($path,'r');self::ensure(is_resource($dir),'Cannot open directory');
        try{self::ensure(fsync($dir),'Cannot sync directory');}finally{fclose($dir);}
    }

    private static function install(string $root,string $host,array $form): void
    {
        $title=self::text(self::str($form,'title',800),200);
        $organization=self::text(self::str($form,'organization',800),200,true);
        $tz=self::str($form,'timezone',100);
        if (!in_array($tz,\DateTimeZone::listIdentifiers(\DateTimeZone::ALL_WITH_BC),true) && $tz!=='UTC') throw new \InvalidArgumentException('Выберите часовой пояс.');
        [$login,$name]=FirstAdministrator::identity(self::str($form,'login',64),self::str($form,'full_name',800));
        $pw=self::str($form,'password',256);$confirm=self::str($form,'confirm',256);
        $attachment=self::str($form,'attachments',1);
        if (!in_array($attachment,['0','1'],true)) throw new \InvalidArgumentException('Некорректная настройка вложений.');
        $defaults=require $root.'/config/defaults.php';
        $local=['title'=>$title,'organization'=>$organization,'timezone'=>$tz,'locale'=>'ru','allowed_hosts'=>[$host],'require_https'=>true,'attachments'=>['enabled'=>$attachment==='1']];
        $c=Configuration::merge($defaults,$local);
        $passwords=new Passwords($c['password_security']);
        if (!hash_equals($pw,$confirm)||!$passwords->acceptable($pw)) throw new \InvalidArgumentException('Пароли должны совпадать и содержать не менее 8 символов, заглавную букву и цифру.');
        Configuration::validatePortable($c);
        if ($attachment==='1') {
            $store=new AttachmentStore($root.'/storage/attachments',$c['attachments']);
            if ($store->options()!==$store->uploadOptions()) throw new \InvalidArgumentException('Лимиты PHP для вложений недостаточны. Настройте FPM или выключите вложения.');
        }
        self::ensure(self::cleanTarget($root),'Installation target no longer clean');
        $stage=$root.self::STAGE;
        self::ensure(mkdir($stage,0700),'Cannot create stage');
        // A crash leaves a detectable partial installation; never retry against it automatically.
        $dbfile=$stage.'/database.sqlite';
        $dbconfig=$c['database'];$dbconfig['path']=$dbfile;
        $db=Database::connect($dbconfig,true);
        self::ensure(chmod($dbfile,0600),'Cannot protect staged DB');
        $m=new Migrator($db,$root.'/database/migrations');$m->migrate();
        FirstAdministrator::create($db,$passwords,$login,$name,$pw);
        unset($pw,$confirm);
        self::ensure(!in_array('pending',$m->status(),true) && $db->query('PRAGMA integrity_check')->fetchAll(PDO::FETCH_COLUMN)===['ok'] && $db->query('PRAGMA foreign_key_check')->fetchAll()===[] && (int)$db->query("SELECT count(*) FROM users WHERE role='admin' AND is_active=1")->fetchColumn()===1,'Staged database verification failed');
        unset($m,$db);
        $key=random_bytes(32);new SecretCipher($key);
        self::write($stage.'/totp.key',$key);sodium_memzero($key);
        // This is the same constrained JSON-in-PHP format as the CLI installer.
        // Never evaluate this staged file under root; inspect or reconstruct it on promotion.
        $encoded=base64_encode(json_encode($local,JSON_UNESCAPED_UNICODE|JSON_THROW_ON_ERROR));
        self::write($stage.'/local.php',"<?php\nreturn json_decode(base64_decode('".$encoded."',true),true,512,JSON_THROW_ON_ERROR);\n");
        $f=fopen($dbfile,'rb');self::ensure(is_resource($f),'Cannot open staged DB');
        try { self::ensure(fsync($f),'Cannot sync database'); } finally { fclose($f); }
        self::ensure(!self::present($root.self::DB) && link($dbfile,$root.self::DB),'Cannot publish database without replacement');
        self::syncDirectory(dirname($root.self::DB));
        self::ensure(unlink($dbfile),'Cannot detach staged database');
        self::syncDirectory($stage);
        self::syncDirectory(dirname($stage));
        self::write($stage.'/ready',"ready\n");
        self::syncDirectory($stage);
    }

    // A no-referrer policy can turn a same-origin form POST's Origin into "null".
    // Fetch Metadata is browser-controlled; CSRF and the setup key remain mandatory.
    private static function originAllowed(array $server,string $host): bool
    {
        $origin=$server['HTTP_ORIGIN']??null;
        $site=$server['HTTP_SEC_FETCH_SITE']??null;
        if ($site!==null && $site!=='same-origin') return false;
        if ($origin==='null') return $site==='same-origin';
        return $origin===null || $origin==='https://'.$host;
    }

    public static function handle(string $root,array $server,array $form,array $cookies,array $files): void
    {
        header('Cache-Control: no-store');header('Referrer-Policy: no-referrer');
        header('X-Content-Type-Options: nosniff');header('X-Frame-Options: DENY');header('X-Robots-Tag: noindex, nofollow');
        header("Content-Security-Policy: default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'");
        $r=Request::fromServer($server);
        if (!$r->hasValidPath() || !in_array($r->path,['/','/setup'],true)) { http_response_code(404); return; }
        if (!$r->secure) { http_response_code(403); return; }
        if (!in_array($r->method,['GET','HEAD','POST'],true) || ($r->method==='POST' && $r->path!=='/setup')) { http_response_code(405);header('Allow: GET, HEAD, POST');return; }
        $token=self::token($root);
        if ($token!==null && !hash_equals($token[0],$r->host)) { http_response_code(400);return; }
        if ($token===null) { self::page($r,503,'Установка недоступна','Для первой установки требуется подготовить права и одноразовый ключ согласно INSTALL.md.');return; }
        if (!self::directory($root,0,false) || !self::directory($root.'/storage',0,false) || !self::directory($root.'/storage/setup',33,true)) { self::page($r,503,'Установка недоступна','Подготовьте закрытый рабочий каталог согласно INSTALL.md.');return; }
        $lock=fopen($root.'/storage/setup','r');
        if ($lock===false || !flock($lock,LOCK_EX|LOCK_NB)) { if(is_resource($lock))fclose($lock);header('Retry-After: 2');self::page($r,503,'Установка занята','Повторите попытку.');return; }
        try {
            // Re-read after the lock: concurrent submissions may have consumed the installation.
            $token=self::token($root);
            if ($token===null || !hash_equals($token[0],$r->host)) { http_response_code(404);return; }
            if (!self::cleanTarget($root)) {
                if ($r->method==='POST') { self::page($r,409,'Повторная установка запрещена','Существующие данные не изменены.');return; }
                if (self::ready($root)) self::page($r,200,'Установка подготовлена','База данных и администратор созданы. Для входа осталось защитить конфигурацию на сервере.',[],null,true);
                else self::page($r,503,'Установка заблокирована','Обнаружена существующая или незавершённая установка. Данные не будут перезаписаны. Проверьте состояние по документации.');
                return;
            }
            $nonce=$cookies[self::COOKIE]??null;
            if ($r->method==='POST') {
                $length=(string)($server['CONTENT_LENGTH']??'');
                $content=strtolower(trim(explode(';',(string)($server['CONTENT_TYPE']??''),2)[0]));
                if ($files!==[] || $content!=='application/x-www-form-urlencoded' || !ctype_digit($length) || (int)$length>16384) { http_response_code(400);return; }
                if (!self::originAllowed($server,$token[0]) || !is_string($nonce) || !preg_match('/\A[a-f0-9]{64}\z/',$nonce) || !is_string($form['_csrf']??null) || !hash_equals($nonce,$form['_csrf']) || !is_string($form['setup_token']??null) || !hash_equals($token[1],$form['setup_token'])) { self::page($r,403,'Доступ запрещён','Неверный ключ установки или сессия формы. Вернитесь на /setup.');return; }
            } else {
                $nonce=bin2hex(random_bytes(32));
                if ($r->method!=='HEAD') setcookie(self::COOKIE,$nonce,['expires'=>0,'path'=>'/','secure'=>true,'httponly'=>true,'samesite'=>'Strict']);
            }
            $checks=self::preflight($root);
            if (in_array(false,$checks,true)) { self::page($r,503,'Проверка окружения','Устраните отмеченные проблемы, затем обновите страницу.',$checks);return; }
            if ($r->method==='POST') {
                try { self::install($root,$token[0],$form); }
                catch (\InvalidArgumentException) { self::page($r,422,'Проверьте параметры','Логин: 3–64 латинских символа, цифры, точка, дефис или подчёркивание. Пароли должны совпадать и соответствовать политике. Проверьте ФИО, часовой пояс и лимиты вложений.',$checks,$nonce);return; }
                // Redirect uses a relative URL; no Host-controlled Location.
                http_response_code(303);header('Location: /setup');return;
            }
            self::page($r,200,'Установка ServiceDesk','Проверка окружения выполнена. Задайте настройки приложения и первого администратора.',$checks,$nonce);
        } catch (Throwable $error) {
            // Do not log request data, credentials, key, or exception messages.
            error_log('[ServiceDesk setup] '.get_class($error).' at '.basename($error->getFile()).':'.$error->getLine());
            self::page($r,500,'Ошибка установки','Установка остановлена. Не удаляйте существующие данные; проверьте состояние по INSTALL.md.');
        } finally { fclose($lock); }
    }

    private static function page(Request $r,int $status,string $title,string $message,array $checks=[],?string $nonce=null,bool $prepared=false): void
    {
        http_response_code($status);header('Content-Type: text/html; charset=UTF-8');
        if ($r->method==='HEAD') return;
        require dirname(__DIR__,2).'/resources/views/setup.php';
    }
}
