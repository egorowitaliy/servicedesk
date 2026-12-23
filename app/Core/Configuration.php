<?php
declare(strict_types=1);
namespace ServiceDesk\Core;

use PDO;
use RuntimeException;
use ServiceDesk\Security\{Session,Passwords,LoginThrottle,AccountThrottle,TwoFactorPolicy,TwoFactorThrottle,ProfileFactorThrottle,ApiAccess,TotpUri};
use ServiceDesk\Services\{AttachmentStore,InvitationService};

final class Configuration
{
    // The same layout/configuration contract is used for backup and restore.
    public static function validatePortable(array $c): void
    {
        // Layout and TOTP issuer consume these values as strict strings.
        // Validate every display field, not just individual reported examples.
        foreach (['title','organization','developer_name','developer_url','developer_telegram'] as $field) {
            if (!is_string($c[$field] ?? null)) throw new RuntimeException('Invalid display configuration: '.$field);
        }
        TotpUri::normalizeIssuer($c['title']);
        self::validate($c);
        if ($c['require_https'] !== true) throw new RuntimeException('HTTPS required.');
        if (!is_array($c['allowed_hosts']) || !$c['allowed_hosts']) throw new RuntimeException('No allowed hosts.');
        foreach ($c['allowed_hosts'] as $host) {
            if (!is_string($host) || !preg_match('/\A[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?\z/', $host)) throw new RuntimeException('Invalid allowed host.');
        }
        if ($c['database']['path'] !== 'storage/database/servicedesk.sqlite') throw new RuntimeException('Portable layout requires relative default database path.');
        if ($c['favicon_png_base64'] !== null && (!is_string($c['favicon_png_base64']) || strlen($c['favicon_png_base64']) > 349528 || !Favicon::valid(base64_decode($c['favicon_png_base64'],true) ?: ''))) throw new RuntimeException('Invalid custom favicon.');
        if (!in_array($c['appearance_palette'], ['slate','graphite'], true) || !is_bool($c['header_brand_icon']) || !is_bool($c['header_show_organization'])) throw new RuntimeException('Invalid appearance configuration.');
        if (!is_string($c['timezone']) || !@date_default_timezone_set($c['timezone'])) throw new RuntimeException('Invalid timezone.');
    }

    public static function merge(array $defaults,array $local): array
    {
        if (array_key_exists('ad',$local) && !is_array($local['ad'])) throw new RuntimeException('Invalid AD configuration');
        $config=array_replace($defaults,$local);
        foreach (['database','attachments','session_security','password_security','login_security','registration_security','two_factor','api','ad'] as $section) {
            $config[$section]=array_replace($defaults[$section],$local[$section]??[]);
        }
        return $config;
    }

    public static function validate(array $c): void
    {
        \ServiceDesk\Security\ApiConfig::validate($c);
        \ServiceDesk\Security\AdConfig::validate($c);
        $locale=$c['locale'] ?? null;
        if (!is_string($locale) || !preg_match('/\A[a-z]{2}(?:-[A-Z]{2})?\z/', $locale)
            || !is_readable(APP_ROOT.'/resources/lang/'.$locale.'/messages.php')) throw new RuntimeException('Invalid locale');
        $memory=new PDO('sqlite::memory:',null,null,[PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION]);
        new Session($c['session_security']);
        $passwords=new Passwords($c['password_security']);
        new LoginThrottle($memory,$c['login_security']);
        new AccountThrottle($memory,$c['login_security']);
        new TwoFactorPolicy($c['two_factor']);
        new TwoFactorThrottle($memory,$c['two_factor']);
        new ProfileFactorThrottle($memory,$c['two_factor']);
        new InvitationService($memory,$passwords,$c['registration_security']);
        if (!is_bool($c['attachments']['enabled'] ?? null)) throw new RuntimeException('Invalid attachment toggle');
        $store=new AttachmentStore(APP_ROOT.'/storage/attachments',array_replace($c['attachments'],['enabled'=>true]));
        $store->options();
        if (!is_int($c['attachments']['quota_bytes'] ?? null) || $c['attachments']['quota_bytes'] < 1) throw new RuntimeException('Invalid attachment quota');
        if (strtoupper($c['database']['journal_mode'] ?? '') !== 'DELETE' || !is_int($c['database']['busy_timeout_ms'] ?? null)
            || $c['database']['busy_timeout_ms'] < 0 || $c['database']['busy_timeout_ms'] > 60000) throw new RuntimeException('Invalid database settings');
        foreach ([$c['web_auth_allowed_networks'] ?? null, $c['api']['allowed_networks'] ?? []] as $list) {
            if ($list===null) continue;
            if (!is_array($list) || !array_is_list($list)) throw new RuntimeException('Invalid network list');
            foreach ($list as $cidr) {
                if (!is_string($cidr) || !str_contains($cidr,'/')) throw new RuntimeException('Invalid CIDR');
                [$address]=explode('/',$cidr,2);
                if (filter_var($address,FILTER_VALIDATE_IP)===false || !ApiAccess::contains($address,$cidr)) throw new RuntimeException('Invalid CIDR');
            }
        }
    }
}
