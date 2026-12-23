<?php

declare(strict_types=1);

namespace ServiceDesk\Controllers;

use ServiceDesk\Core\View;
use ServiceDesk\Database\Database;
use ServiceDesk\Repositories\UserRepository;
use ServiceDesk\Security\AccountThrottle;
use ServiceDesk\Security\AuthLog;
use ServiceDesk\Security\Csrf;
use ServiceDesk\Security\LoginAttemptLock;
use ServiceDesk\Security\LoginThrottle;
use ServiceDesk\Security\LoginIpBan;
use ServiceDesk\Security\Passwords;
use ServiceDesk\Security\RecoveryFlash;
use ServiceDesk\Security\InvitationFlash;
use ServiceDesk\Security\PendingAuth;
use ServiceDesk\Security\SecretCipher;
use ServiceDesk\Security\Session;
use ServiceDesk\Security\SessionTrust;
use ServiceDesk\Security\TwoFactorPolicy;
use ServiceDesk\Security\TwoFactorThrottle;
use ServiceDesk\Security\ProfileFactorThrottle;
use ServiceDesk\Security\TotpSetup;
use ServiceDesk\Services\AuthService;
use ServiceDesk\Services\AdminUserService;
use ServiceDesk\Services\QueueService;
use ServiceDesk\Services\TicketService;
use ServiceDesk\Services\InvitationService;
use ServiceDesk\Services\ReauthService;
use ServiceDesk\Services\ProfileService;
use ServiceDesk\Services\SecondFactorAttempt;
use ServiceDesk\Services\TwoFactorService;

final readonly class ControllerContext
{
    public bool $edgeBanEvents;
    public \ServiceDesk\Services\ApiSettings $apiSettings;
    public array $apiCeiling;
    public Session $session;
    public Csrf $csrf;
    public AuthService $auth;
    public \ServiceDesk\Services\AdIdentityService $ad;
    public LoginIpBan $ipBan;
    public ReauthService $reauth;
    public UserRepository $users;
    public AuthLog $log;
    public PendingAuth $pending;
    public SessionTrust $trust;
    public TwoFactorPolicy $policy;
    public TwoFactorService $twoFactor;
    public SecondFactorAttempt $factorAttempt;
    public SecondFactorAttempt $profileFactorAttempt;
    public TotpSetup $setup;
    public RecoveryFlash $recoveryFlash;
    public ProfileService $profile;
    public AdminUserService $adminUsers;
    public \ServiceDesk\Services\AdminReportService $reports;
    public \ServiceDesk\Services\CleanupService $cleanup;
    public QueueService $queues;
    public TicketService $tickets;
    public \ServiceDesk\Services\AttachmentStore $attachments;
    public InvitationService $invitations;
    public InvitationFlash $invitationFlash;
    public int $passwordMinLength;
    public int $passwordMaxBytes;
    public int $uploadBudgetBytes;

    public function __construct(
        array $config,
        public View $view
    ) {
        $this->edgeBanEvents =
            ($config['edge_ban_events'] ?? false) === true;

        $pdo = Database::connect($config['database']);
        $this->apiSettings = new \ServiceDesk\Services\ApiSettings($pdo);
        $this->apiCeiling = \ServiceDesk\Security\ApiConfig::validate($config);
        $this->ipBan = new LoginIpBan($pdo);

        $this->session = new Session(
            $config['session_security']
        );

        $this->csrf = new Csrf($this->session);
        $keyPath = APP_ROOT . '/config/totp.key';
        $key = is_file($keyPath) && is_readable($keyPath) ? file_get_contents($keyPath) : false;
        if ($key === false) {
            throw new \RuntimeException('Encryption key is unavailable.');
        }
        $cipher = new SecretCipher($key);
        $this->recoveryFlash = new RecoveryFlash($this->session, $key);

        $this->users = new UserRepository($pdo);
        $adConfig = \ServiceDesk\Security\AdConfig::validate($config);
        $this->ad = new \ServiceDesk\Services\AdIdentityService($pdo,$adConfig,new \ServiceDesk\Services\LdapDirectory($adConfig));

        $this->log = new AuthLog(
            APP_ROOT . '/storage/logs/auth.log'
        );

        $this->policy = new TwoFactorPolicy(
            $config['two_factor']
        );

        $this->pending = new PendingAuth(
            $this->session, $this->policy
        );

        $this->trust = new SessionTrust(
            $this->session, $this->policy
        );

        $this->twoFactor = new TwoFactorService(
            $pdo,
            $cipher
        );

        $this->setup = new TotpSetup(
            $this->session,
            $cipher
        );

        $this->factorAttempt = new SecondFactorAttempt(
            $this->twoFactor,
            new TwoFactorThrottle(
                $pdo, $config['two_factor']
            ),
            new LoginAttemptLock(
                APP_ROOT . '/storage/cache/two-factor-locks'
            ),
            $this->log
        );

        $this->profileFactorAttempt = new SecondFactorAttempt(
            $this->twoFactor,
            new ProfileFactorThrottle(
                $pdo, $config['two_factor']
            ),
            new LoginAttemptLock(
                APP_ROOT . '/storage/cache/two-factor-locks'
            ),
            $this->log
        );

        $this->reauth = new ReauthService(
            $pdo,
            $this->users,
            new LoginAttemptLock(
                APP_ROOT . '/storage/cache/login-locks'
            ),
            $this->log,
            $config['password_security']['max_bytes'],
            $this->ad
        );

        $passwords = new Passwords($config['password_security']);
        $this->passwordMinLength = (int) $config['password_security']['min_length'];
        $this->passwordMaxBytes = (int) $config['password_security']['max_bytes'];
        $this->profile = new ProfileService($this->users, $passwords, $this->reauth);
        $this->adminUsers = new AdminUserService($pdo, $passwords);
        $this->reports = new \ServiceDesk\Services\AdminReportService($pdo, $config);
        $this->cleanup = new \ServiceDesk\Services\CleanupService($pdo, APP_ROOT.'/storage/attachments');
        $this->queues = new QueueService($pdo);
        $this->uploadBudgetBytes=(int)$config['attachments']['max_message_bytes'];
        $this->attachments = new \ServiceDesk\Services\AttachmentStore(APP_ROOT.'/storage/attachments',$config['attachments']);
        $this->tickets = new TicketService($pdo,$this->attachments);
        $this->invitations = new InvitationService($pdo, $passwords, $config['registration_security'] ?? ['max_attempts' => 10, 'window_seconds' => 900]);
        $this->invitationFlash = new InvitationFlash($this->session, $key);

        $this->auth = new AuthService(
            $this->users,
            $passwords,
            new LoginThrottle(
                $pdo, $config['login_security']
            ),
            new LoginAttemptLock(
                APP_ROOT . '/storage/cache/login-locks'
            ),
            $this->log,
            new AccountThrottle(
                $pdo, $config['login_security']
            ),
            $this->ad
        );
    }
}
