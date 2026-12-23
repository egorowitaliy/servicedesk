<?php

declare(strict_types=1);

namespace ServiceDesk\Services;

use ServiceDesk\Repositories\UserRepository;
use ServiceDesk\Security\AccountThrottle;
use ServiceDesk\Security\AuthLog;
use ServiceDesk\Security\LoginAttemptLock;
use ServiceDesk\Security\LoginThrottle;
use ServiceDesk\Security\Passwords;

final readonly class AuthService
{
    public function __construct(
        private UserRepository $users,
        private Passwords $passwords,
        private LoginThrottle $throttle,
        private LoginAttemptLock $lock,
        private AuthLog $log,
        private AccountThrottle $accountThrottle,
        private ?AdIdentityService $ad = null
    ) {
    }

    private function busy(): array
    {
        return [
            'status' => 'busy',
            'retry_after' => 1,
        ];
    }

    public function authenticate(
        string $ip,
        string $login,
        string $password,
        ?\ServiceDesk\Core\Request $request = null
    ): array {
        $ip = LoginThrottle::normalizeIp($ip);
        $rawLogin = trim($login);
        $domainLogin = str_contains($rawLogin,'@');
        $principal = $domainLogin ? $this->ad?->principal($rawLogin) : null;
        $login = $domainLogin ? 'ad-'.substr(hash('sha256',$principal??$rawLogin),0,60) : strtolower($rawLogin);

        try {
        $result = $this->lock->run(
            $ip,
            function () use ($ip, $login, $password, $domainLogin, $principal, $request): array {
                $until = $this->throttle->blockedUntil($ip);

                if ($until > 0) {
                    return [
                        'status' => 'blocked',
                        'blocked_until' => $until,
                    ];
                }

                if ($domainLogin && ($principal===null || !$this->ad?->enabledFor($request))) {
                    $this->passwords->burnDummy($password);
                    return $this->failure($ip);
                }
                if (!UserRepository::validLogin($login)) {
                    $this->passwords->burnDummy($password);

                    return $this->failure($ip);
                }

                return $this->lock->runAccount(
                    $login,
                    fn(): array => $domainLogin
                        ? $this->attemptAd($ip,$login,$principal,$password,$request)
                        : $this->attempt($ip,$login,$password)
                ) ?? $this->busy();
            }
        );

        return $result ?? $this->busy();
        } catch (\PDOException $e) {
            if (in_array(((int)($e->errorInfo[1]??0))&255,[5,6],true)) return $this->busy();
            throw $e;
        }
    }

    public function authenticateKerberos(\ServiceDesk\Core\Request $request,mixed $authorization):array
    {
        $ip=LoginThrottle::normalizeIp($request->ip);
        if($this->ad?->kerberosGeneration($request)===null)return ['status'=>'invalid'];
        try {
            return $this->lock->run($ip,function()use($request,$authorization,$ip){
                $until=$this->throttle->blockedUntil($ip);
                if($until>0)return ['status'=>'blocked','blocked_until'=>$until];
                try {$proof=(new \ServiceDesk\Security\KerberosAcceptor())->accept($request,$authorization);}
                catch(AdUnavailable){return $this->busy();}
                if($proof===null)return $this->failure($ip);
                // The verified SID, not the presented account name, is the identity.
                try {$identity=$this->ad->kerberosIdentity($proof,$request);}
                catch(AdUnavailable){return $this->busy();}
                if($identity===null)return $this->failure($ip);
                if(!$this->throttle->acceptSuccess($ip))return ['status'=>'blocked','blocked_until'=>$this->throttle->blockedUntil($ip)];
                $this->log->write('KERBEROS_ACCEPTED',$ip,$identity['user_id']);
                return ['status'=>'ok','negotiate_reply'=>$proof['reply']]+$identity;
            })??$this->busy();
        }catch(\PDOException $e){if(in_array(((int)($e->errorInfo[1]??0))&255,[5,6],true))return $this->busy();throw $e;}
    }

    private function attemptAd(string $ip,string $key,string $principal,string $password,?\ServiceDesk\Core\Request $request): array
    {
        if ($this->accountThrottle->blockedUntil($key)>0) return $this->failure($ip);
        try {$identity=$this->ad?->authenticate($principal,$password,$request);}
        catch(AdUnavailable){return $this->busy();}
        if($identity===null){$this->passwords->burnDummy($password);return $this->failure($ip,$key);}
        if(!$this->throttle->acceptSuccess($ip))return ['status'=>'blocked','blocked_until'=>$this->throttle->blockedUntil($ip)];
        $this->accountThrottle->clear($key);
        $this->log->write('PASSWORD_ACCEPTED',$ip,$identity['user_id']);
        return ['status'=>'ok']+$identity;
    }

    private function attempt(
        string $ip,
        string $login,
        string $password
    ): array {
        if ($this->accountThrottle->blockedUntil($login) > 0) {
            // Do not disclose account lockout or extend it.
            return $this->failure($ip);
        }

        $user = $this->users->findForLogin($login);

        if ($user === null) {
            $this->passwords->burnDummy($password);
            return $this->failure($ip, $login);
        }
        $hash = $user['password_hash'];
        if ($hash===AdIdentityService::NO_LOCAL_PASSWORD || $this->ad?->mapping((int)$user['id'])!==null) {
            $this->passwords->burnDummy($password);return $this->failure($ip,$login);
        }

        $verified = $this->passwords->verify(
            $password,
            $hash
        );

        if (
            !$verified
            || (int) $user['is_active'] !== 1
        ) {
            return $this->failure($ip, $login);
        }

        $newHash = $hash;

        if (
            $this->passwords->needsRehash($hash)
            && $this->passwords->acceptable($password)
        ) {
            $newHash = $this->passwords->hash($password);
        }

        if (!$this->users->recordLogin($user, $newHash)) {
            return $this->failure($ip, $login);
        }

        if (!$this->throttle->acceptSuccess($ip)) {
            return [
                'status' => 'blocked',
                'blocked_until' =>
                    $this->throttle->blockedUntil($ip),
            ];
        }

        $this->accountThrottle->clear($login);

        $this->log->write('PASSWORD_ACCEPTED', $ip);

        return [
            'status' => 'ok',
            'user_id' => (int) $user['id'],
            'auth_version' => (int) $user['auth_version'],
        ];
    }

    private function failure(
        string $ip,
        ?string $login = null
    ): array {
        $state = $this->throttle->recordFailure($ip, null, $login===null ? null : $this->accountThrottle, $login);

        $this->log->write('LOGIN_FAILED', $ip);

        if ($state['blocked_until'] > 0) {
            $this->log->write('LOGIN_BLOCKED', $ip);

            return [
                'status' => 'blocked',
                'blocked_until' => $state['blocked_until'],
                'ip_ban_created' => $state['ip_ban_created'],
            ];
        }

        return [
            'status' => 'invalid',
            'remaining' => $state['remaining'],
        ];
    }

    public function blockedUntil(string $ip): int
    {
        return $this->throttle->blockedUntil($ip);
    }

    public function currentUser(?array $identity, ?\ServiceDesk\Core\Request $request = null): ?array
    {
        if ($identity === null) {
            return null;
        }

        if(array_key_exists('kerberos_generation',$identity)){
            $generation=$this->ad?->kerberosGeneration($request);
            if($generation===null||!is_string($identity['kerberos_generation'])||!hash_equals($generation,$identity['kerberos_generation']))return null;
        }
        $user=$this->users->findIdentity($identity['user_id'],$identity['auth_version']);
        if($user===null)return null;
        $user=$this->ad===null?$user:$this->ad->current($user,$request);
        if(array_key_exists('kerberos_generation',$identity)&&($user['auth_source']??null)!=='ad')return null;
        return $user;
    }
}
