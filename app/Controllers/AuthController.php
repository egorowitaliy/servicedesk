<?php

declare(strict_types=1);

namespace ServiceDesk\Controllers;

use ServiceDesk\Core\Request;
use ServiceDesk\Core\Response;
use ServiceDesk\Services\InvitationService;
use ServiceDesk\Services\ProfileService;

final readonly class AuthController extends Controller
{
    private function finish(
        Request $request,
        array $identity,
        string $method,
        ?array $recoveryCodes = null
    ): Response {
        $until = $this->context->ipBan->blockedUntil($request->ip);

        if ($until > 0) {
            $this->context->pending->cancel();

            return $this->blocked($until);
        }

        $user = $this->context->auth->currentUser($identity,$request);

        if ($user === null) {
            $this->context->session->logout();

            return $this->redirect('/login');
        }

        $id = (int) $user['id'];
        $version = (int) $user['auth_version'];

        $enabled = $this->context->twoFactor->isEnabled(
            $id, $version
        );

        if (
            $enabled === null
            || !$this->context->users->completeLogin(
                $id, $version
            )
        ) {
            $this->context->session->logout();

            return $this->redirect('/login');
        }

        $this->context->trust->establish(
            $id,
            $version,
            $user['role'],
            $enabled,
            $method,
            $request->host,
            $request->ip,
            kerberosGeneration: $identity['kerberos_generation']??null
        );

        $until = $this->context->ipBan->blockedUntil($request->ip);
        if ($until > 0) {
            $this->context->session->logout();
            return $this->blocked($until);
        }
        if ($this->currentUser($request, false) === null) {
            return $this->redirect('/login');
        }

        $this->context->log->write(
            'LOGIN_SUCCESS', $request->ip
        );

        if ($recoveryCodes !== null) {
            $this->context->recoveryFlash->put($id, $version, $request->host, $recoveryCodes);
            return $this->redirect('/security');
        }
        return $this->redirect($this->passwordRequired($user) ? '/profile/password' : '/');
    }

    private function blocked(
        int $until,
        string $message = 'auth.blocked.message'
    ): Response {
        $seconds = max(1, $until - time());

        return $this->context->view->render(
            $this->context->view->translate('auth.blocked.title'),
            'login-blocked',
            [
                'seconds' => $seconds,
                'message' => $message,
            ],
            429
        )->withHeader('Retry-After', (string) $seconds);
    }

    private function blockedResult(
        Request $request,
        array $result,
        string $message = 'auth.blocked.message'
    ): Response {
        $response = $this->blocked(
            max(
                $result['blocked_until'],
                $this->context->ipBan->blockedUntil($request->ip)
            ),
            $message
        );

        if (
            $this->context->edgeBanEvents
            && ($result['ip_ban_created'] ?? false) === true
        ) {
            $response = $response->withHeader(
                'X-ServiceDesk-Event',
                'ip-ban'
            );
        }

        return $response;
    }

    private function form(
        string $error = '',
        ?int $remaining = null,
        int $status = 200,
        ?Request $request = null,
        bool $directSso = false
    ): Response {
        return $this->context->view->render(
            $this->context->view->translate('auth.title'),
            'login',
            [
                'csrf' => $this->context->csrf->token(),
                'error' => $error,
                'remaining' => $remaining,
                'ad_login' => $this->context->ad->enabledFor($request),
                'kerberos_login' => $this->context->ad->kerberosGeneration($request)!==null,
                'direct_sso' => $directSso && $this->context->ad->kerberosGeneration($request)!==null,
            ],
            $status
        );
    }

    private function factorForm(
        string $error = '',
        int $status = 200
    ): Response {
        return $this->context->view->render(
            $this->context->view->translate('totp.title'),
            'two-factor',
            [
                'csrf' => $this->context->csrf->token(),
                'error' => $error,
            ],
            $status
        );
    }

    public function showLogin(Request $request, bool $directSso = false): Response
    {
        $until = $this->context->ipBan->blockedUntil($request->ip);

        if ($until > 0) {
            return $this->blocked($until);
        }

        if ($this->currentUser($request) !== null) {
            return $this->redirect('/');
        }

        if ($this->context->pending->current(
            $request->host, $request->ip
        ) !== null) {
            return $this->redirect('/login/totp');
        }

        return $this->form(request: $request, directSso: $directSso);
    }

    public function login(
        Request $request,
        array $post
    ): Response {
        $until = $this->context->ipBan->blockedUntil($request->ip);

        if ($until > 0) {
            return $this->blocked($until);
        }

        if (!$this->context->csrf->valid($post['_csrf'] ?? null)) {
            return $this->context->view->error(403);
        }

        if ($this->currentUser($request) !== null) {
            return $this->redirect('/');
        }

        $login = $post['login'] ?? null;
        $password = $post['password'] ?? null;

        if (!is_string($login) || !is_string($password)) {
            return $this->context->view->error(400);
        }

        unset($_SESSION['_sd_kerberos_start']);
        $result = $this->context->auth->authenticate(
            $request->ip, $login, $password, $request
        );

        if ($result['status'] === 'ok') return $this->afterProof($request,$result);

        if ($result['status'] === 'blocked') {
            return $this->blockedResult($request, $result);
        }

        $until = $this->context->ipBan->blockedUntil($request->ip);

        if ($until > 0) {
            return $this->blocked($until);
        }

        if ($result['status'] === 'busy') {
            return $this->form(
                'auth.busy', null, 429, $request
            )->withHeader(
                'Retry-After',
                (string) $result['retry_after']
            );
        }

        return $this->form(
            'auth.invalid',
            $result['remaining'],
            422, $request
        );
    }

    private function afterProof(Request $request,array $result):Response
    {
        $until = $this->context->ipBan->blockedUntil($request->ip);

        if ($until > 0) {
            return $this->blocked($until);
        }

        $user = $this->context->auth->currentUser($result,$request);

        if ($user === null) {
            return $this->redirect('/login');
        }

        $id = (int) $user['id'];
        $version = (int) $user['auth_version'];

        $enabled = $this->context->twoFactor->isEnabled(
            $id, $version
        );

        if ($enabled === null) {
            return $this->redirect('/login');
        }

        $decision = $this->context->policy->decision(
            $user['role'],
            $enabled,
            $request->ip
        );

        if ($decision === 'password_only') {
            return $this->finish(
                $request, $result, 'password'
            );
        }

        if ($decision === 'trusted_network') {
            return $this->finish(
                $request, $result, 'trusted_network'
            );
        }

        if ($decision === 'enroll') {
            $this->context->pending->begin($id, $version, 'enroll', $request->host, $request->ip, $result['kerberos_generation']??null);
            $this->context->setup->begin($id, $version, $request->host, $request->ip,
                $this->context->policy->challengeTimeout());
            return $this->redirect('/login/totp');
        }

        $this->context->pending->begin(
            $id,
            $version,
            'challenge',
            $request->host,
            $request->ip,
            $result['kerberos_generation']??null
        );

        return $this->redirect('/login/totp');
    }

    public function kerberosStart(Request $request,array $post):Response
    {
        $generation=$this->context->ad->kerberosGeneration($request);
        if($generation===null)return $this->context->view->error(404);
        $until=$this->context->ipBan->blockedUntil($request->ip);
        if($until>0)return $this->blocked($until);
        if(!$this->context->csrf->valid($post['_csrf']??null))return $this->context->view->error(403);
        if($this->currentUser($request)!==null)return $this->redirect('/');
        if($this->context->pending->current($request->host,$request->ip)!==null)return $this->redirect('/login/totp');
        $this->context->session->start();
        $_SESSION['_sd_kerberos_start']=['host'=>$request->host,'ip'=>$request->ip,'until'=>time()+120,'generation'=>$generation];
        return $this->redirect('/login/kerberos');
    }
    public function kerberos(Request $request,mixed $authorization):Response
    {
        $generation=$this->context->ad->kerberosGeneration($request);
        if($generation===null)return $this->context->view->error(404);
        $until=$this->context->ipBan->blockedUntil($request->ip);
        if($until>0)return $this->blocked($until);
        if($this->currentUser($request)!==null)return $this->redirect('/');
        if($this->context->pending->current($request->host,$request->ip)!==null)return $this->redirect('/login/totp');
        $s=$_SESSION['_sd_kerberos_start']??null;
        if(!is_array($s)||($s['host']??null)!==$request->host||($s['ip']??null)!==$request->ip||($s['generation']??null)!==$generation||!is_int($s['until']??null)||$s['until']<=time()){
            unset($_SESSION['_sd_kerberos_start']);return $this->redirect('/login');
        }
        if($authorization===null||$authorization==='')return $this->form('ad.kerberos_unavailable',null,401,$request)->withHeader('WWW-Authenticate','Negotiate');
        unset($_SESSION['_sd_kerberos_start']);
        $result=$this->context->auth->authenticateKerberos($request,$authorization);
        if($result['status']==='blocked')return $this->blockedResult($request,$result);
        if($result['status']==='busy')return $this->form('auth.busy',null,429,$request)->withHeader('Retry-After','1');
        if($result['status']!=='ok')return $this->form('ad.kerberos_invalid',$result['remaining']??null,422,$request);
        $response=$this->afterProof($request,$result);
        $target=$response->headers['Location']??null;
        if($response->status===303&&in_array($target,['/','/login/totp','/login'],true)){
            // A 2xx final Negotiate response is required for mutual authentication.
            $response=$this->context->view->render($this->context->view->translate('ad.kerberos_continue'),'kerberos-continue',['target'=>$target])->withHeader('Refresh','0; url='.$target);
        }
        return $response->withHeader('WWW-Authenticate','Negotiate '.$result['negotiate_reply']);
    }

    public function challenge(
        Request $request,
        ?array $post = null
    ): Response {
        $until = $this->context->ipBan->blockedUntil($request->ip);

        if ($until > 0) {
            return $this->blocked($until);
        }

        $state = $this->context->pending->current(
            $request->host,
            $request->ip
        );

        if ($state === null) {
            return $this->redirect('/login');
        }

        $user = $this->context->auth->currentUser($state,$request);

        if ($state['purpose'] === 'enroll') {
            return $this->requiredEnrollment($request, $state, $user, $post);
        }

        if (
            $user === null
            || $state['purpose'] !== 'challenge'
            || $this->context->twoFactor->isEnabled(
                $state['user_id'],
                $state['auth_version']
            ) !== true
            || $this->context->policy->decision(
                $user['role'], true, $request->ip
            ) !== 'challenge'
        ) {
            $this->context->pending->cancel();

            return $this->redirect('/login');
        }

        $until = $this->context->factorAttempt->blockedUntil(
            $request->ip, $state['user_id']
        );

        if ($until > 0) {
            return $this->blocked($until, 'totp.blocked');
        }

        if ($post === null) {
            return $this->factorForm();
        }

        if (!$this->context->csrf->valid($post['_csrf'] ?? null)) {
            return $this->context->view->error(403);
        }

        $code = $post['code'] ?? null;

        if (!is_string($code)) {
            return $this->context->view->error(400);
        }

        $result = $this->context->factorAttempt->verify(
            $request->ip,
            $state['user_id'],
            $state['auth_version'],
            $code
        );

        if ($result['status'] === 'ok') {
            if ($this->context->ipBan->blockedUntil($request->ip) > 0) {
                $this->context->pending->cancel();

                return $this->redirect('/login');
            }

            return $this->finish(
                $request, $state, 'two_factor'
            );
        }

        if ($result['status'] === 'expired') {
            $this->context->pending->cancel();

            return $this->redirect('/login');
        }

        if ($result['status'] === 'blocked') {
            return $this->blockedResult(
                $request,
                $result,
                'totp.blocked'
            );
        }

        $until = $this->context->ipBan->blockedUntil($request->ip);

        if ($until > 0) {
            return $this->blocked($until);
        }

        if ($result['status'] === 'busy') {
            return $this->factorForm(
                'auth.busy', 429
            )->withHeader('Retry-After', '1');
        }

        return $this->factorForm('totp.invalid', 422);
    }

    private function requiredEnrollment(
        Request $request, array $state, ?array $user, ?array $post
    ): Response {
        $id = $state['user_id'];
        $version = $state['auth_version'];
        if ($user === null || $this->context->twoFactor->isEnabled($id, $version) !== false
            || $this->context->policy->decision($user['role'], false, $request->ip) !== 'enroll') {
            $this->context->pending->cancel();
            return $this->redirect('/login');
        }
        $until = $this->context->factorAttempt->blockedUntil($request->ip, $id);
        if ($until > 0) {
            return $this->blocked($until, 'totp.blocked');
        }
        $secret = $this->context->setup->secret($id, $version, $request->host, $request->ip);
        if ($secret === null) {
            $this->context->pending->cancel();
            return $this->redirect('/login');
        }
        $form = fn(string $error = '', int $status = 200): Response => $this->context->view->render(
            $this->context->view->translate('totp.title'), 'security', [
                'login_enrollment' => true, 'available' => true, 'enabled' => false,
                'secret' => $secret, 'account' => $user['directory_login'] ?? $user['login'],
                'ad_managed' => ($user['auth_source'] ?? null) === 'ad',
                'csrf' => $this->context->csrf->token(), 'error' => $error,
            ], $status
        );
        if ($post === null) {
            return $form();
        }
        if (!$this->context->csrf->valid($post['_csrf'] ?? null)) {
            return $this->context->view->error(403);
        }
        $code = $post['code'] ?? null;
        if (!is_string($code)) {
            return $this->context->view->error(400);
        }
        $result = $this->context->factorAttempt->enroll($request->ip, $id, $version, $secret, $code);
        if ($result['status'] === 'ok') {
            $this->context->setup->cancel();
            return $this->finish($request, [
                'user_id' => $id, 'auth_version' => $result['auth_version'],
            ] + array_intersect_key($state,['kerberos_generation'=>true]), 'two_factor', $result['recovery_codes']);
        }
        if ($result['status'] === 'expired') {
            $this->context->pending->cancel();
            return $this->redirect('/login');
        }
        if ($result['status'] === 'blocked') {
            return $this->blockedResult($request, $result, 'totp.blocked');
        }
        $until = $this->context->ipBan->blockedUntil($request->ip);
        if ($until > 0) {
            return $this->blocked($until);
        }
        if ($result['status'] === 'busy') {
            return $form('auth.busy', 429)->withHeader('Retry-After', '1');
        }
        return $form('totp.invalid', 422);
    }

    private function registerForm(string $error = '', int $status = 200, array $post = []): Response
    {
        $token = InvitationService::validToken($post['token'] ?? null) ? $post['token'] : '';
        $fields = [];
        foreach (['login', 'full_name', ...array_keys(ProfileService::CONTACT_LIMITS)] as $field) {
            $value = $post[$field] ?? '';
            $fields[$field] = is_string($value) && strlen($value) <= 1024 && preg_match('//u', $value) === 1 ? $value : '';
        }
        return $this->context->view->render($this->context->view->translate('register.title'), 'register', [
            'csrf' => $this->context->csrf->token(), 'error' => $error, 'token' => $token, 'fields' => $fields,
            'min_length' => $this->context->passwordMinLength, 'max_bytes' => $this->context->passwordMaxBytes,
        ], $status);
    }

    private function registrationBlocked(int $until): Response
    {
        return $this->context->view->page($this->context->view->translate('register.title'), $this->context->view->translate('register.blocked'), 429)->withHeader('Retry-After', (string)max(1, $until - time()));
    }

    public function register(Request $request, ?array $post = null): Response
    {
        if ($this->currentUser($request) !== null) return $this->redirect('/');
        if ($this->context->pending->current($request->host, $request->ip) !== null) return $this->redirect('/login/totp');
        $until = $this->context->invitations->blockedUntil($request->ip);
        if ($until > 0) return $this->registrationBlocked($until);
        if ($post === null) return $this->registerForm();
        if (!$this->context->csrf->valid($post['_csrf'] ?? null)) return $this->context->view->error(403);
        $result = $this->context->invitations->register($request->ip, $post);
        if ($result['status'] === 'blocked') return $this->registrationBlocked($result['blocked_until']);
        if ($result['status'] === 'busy') return $this->registerForm('auth.busy', 429, $post)->withHeader('Retry-After', '1');
        if ($result['status'] === 'ok') {
            $this->context->log->write('REGISTRATION_SUCCESS', $request->ip, $result['id']);
            $this->context->session->logout();
            return $this->redirect('/login');
        }
        $this->context->log->write('REGISTRATION_FAILED', $request->ip);
        if ($result['status'] === 'unavailable') unset($post['token']);
        return $this->registerForm('register.' . $result['status'], $result['status'] === 'duplicate' ? 409 : 422, $post);
    }

    public function logout(array $post): Response
    {
        if (!$this->context->csrf->valid($post['_csrf'] ?? null)) {
            // An expired or anonymous session has no authenticated state
            // to revoke. Do not destroy a live identity or pending challenge.
            if ($this->context->session->identity() === null
                && !$this->context->pending->hasState()) {
                return $this->redirect('/login');
            }

            return $this->context->view->error(403);
        }

        $this->context->session->logout();

        return $this->redirect('/login');
    }
}
