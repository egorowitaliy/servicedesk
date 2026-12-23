<?php

declare(strict_types=1);

namespace ServiceDesk\Controllers;

use ServiceDesk\Core\Request;
use ServiceDesk\Core\Response;

final readonly class SecurityController extends Controller
{
    private function securityPage(
        Request $request,
        array $user,
        string $error = '',
        int $status = 200
    ): Response {
        $id = (int) $user['id'];
        $version = (int) $user['auth_version'];

        $enabled = $this->context->twoFactor->isEnabled(
            $id, $version
        );

        if ($enabled === null) {
            $this->context->session->logout();

            return $this->redirect('/login');
        }

        $available = $this->context->policy->allowsEnrollment();

        $secret = $available && !$enabled
            ? $this->context->setup->secret(
                $id, $version,
                $request->host, $request->ip
            )
            : null;

        if ($secret !== null) {
            $until = $this->context->profileFactorAttempt->blockedUntil(
                $request->ip, $id
            );

            if ($until > 0) {
                return $this->securityBlocked(
                    $until, 'totp.blocked'
                );
            }
        }

        return $this->context->view->render(
            $this->context->view->translate('security.title'),
            'security',
            [
                'available' => $available,
                'enabled' => $enabled,
                'secret' => $secret,
                'account' => $user['directory_login']??$user['login'],
                'ad_managed' => ($user['auth_source']??null)==='ad',
                'remaining_codes' => $enabled
                    ? $this->context->twoFactor->remainingCodes($id, $version)
                    : 0,
                'can_disable' => $this->context->policy->allowsDisable(
                    $user['role']
                ),
                'csrf' => $this->context->csrf->token(),
                'error' => $error,
            ],
            $status
        );
    }

    private function securityBlocked(
        int $until,
        string $message
    ): Response {
        return $this->context->view->render(
            $this->context->view->translate('security.operation_blocked'),
            'security-blocked',
            [
                'message' => $this->context->view->translate(
                    $message === 'totp.blocked'
                        ? 'security.factor_blocked'
                        : $message
                ),
            ],
            429
        )->withHeader(
            'Retry-After',
            (string) max(1, $until - time())
        );
    }

    public function security(Request $request): Response
    {
        $user = $this->currentUser($request, true);

        if ($user === null) {
            return $this->redirect('/login');
        }
        $codes = $this->context->recoveryFlash->take((int) $user['id'], (int) $user['auth_version'], $request->host);
        if ($codes !== null) {
            return $this->context->view->render($this->context->view->translate('security.title'), 'security', [
                'recovery_codes' => $codes,
                'password_required' => $this->passwordRequired($user),
            ]);
        }
        if ($this->passwordRequired($user)) {
            return $this->redirect('/profile/password');
        }
        return $this->securityPage($request, $user);
    }

    public function securityAction(
        Request $request,
        array $post,
        string $action
    ): Response {
        $user = $this->currentUser($request);

        if ($user === null) {
            return $this->redirect('/login');
        }

        if (!$this->context->csrf->valid($post['_csrf'] ?? null)) {
            return $this->context->view->error(403);
        }

        if ($this->passwordRequired($user)) {
            return $this->redirect('/profile/password');
        }

        $this->context->session->touch();

        if ($action === 'cancel') {
            $this->context->setup->cancel();

            return $this->redirect('/security');
        }

        if (!$this->context->policy->allowsEnrollment()) {
            $this->context->setup->cancel();

            return $this->context->view->error(403);
        }

        $id = (int) $user['id'];
        $version = (int) $user['auth_version'];

        if ($this->context->twoFactor->isEnabled(
            $id, $version
        ) !== false) {
            $this->context->setup->cancel();

            return $this->redirect('/security');
        }

        $until = $this->context->profileFactorAttempt->blockedUntil(
            $request->ip, $id
        );

        if ($until > 0) {
            return $this->securityBlocked(
                $until, 'totp.blocked'
            );
        }

        if ($action === 'start') {
            $this->context->setup->cancel();

            $password = $post['password'] ?? null;

            if (!is_string($password)) {
                return $this->context->view->error(400);
            }

            $result = $this->context->reauth->verify($user, $password, $request->ip);

            if ($result['status'] === 'blocked') {
                return $this->securityPage(
                    $request, $user, 'security.reauth_blocked', 429
                )->withHeader(
                    'Retry-After',
                    (string) max(1, $result['blocked_until'] - time())
                );
            }

            if ($result['status'] === 'busy') {
                return $this->securityPage(
                    $request, $user, 'auth.busy', 429
                )->withHeader('Retry-After', '1');
            }

            if (
                $result['status'] !== 'ok'
                || ($result['user_id'] ?? null) !== $id
                || ($result['auth_version'] ?? null)
                    !== $version
            ) {
                return $this->securityPage(
                    $request, $user, 'security.password_invalid', 422
                );
            }

            $this->context->setup->begin(
                $id, $version,
                $request->host, $request->ip,
                $this->context->policy->challengeTimeout()
            );

            return $this->redirect('/security');
        }

        if ($action !== 'confirm') {
            return $this->context->view->error(404);
        }

        $secret = $this->context->setup->secret(
            $id, $version,
            $request->host, $request->ip
        );

        if ($secret === null) {
            return $this->securityPage(
                $request, $user,
                'security.expired', 422
            );
        }

        $code = $post['code'] ?? null;

        if (!is_string($code)) {
            return $this->context->view->error(400);
        }

        $result = $this->context->profileFactorAttempt->enroll(
            $request->ip,
            $id,
            $version,
            $secret,
            $code
        );

        if ($result['status'] === 'blocked') {
            return $this->securityBlocked(
                $result['blocked_until'],
                'totp.blocked'
            );
        }

        if ($result['status'] === 'busy') {
            return $this->securityPage(
                $request, $user, 'auth.busy', 429
            )->withHeader('Retry-After', '1');
        }

        if ($result['status'] === 'expired') {
            $this->context->setup->cancel();

            return $this->redirect('/security');
        }

        if ($result['status'] !== 'ok') {
            return $this->securityPage(
                $request, $user, 'totp.invalid', 422
            );
        }

        $this->context->setup->cancel();

        $newVersion = $result['auth_version'];

        $fresh = $this->context->auth->currentUser([
            'user_id' => $id,
            'auth_version' => $newVersion,
        ],$request);

        if ($fresh === null) {
            $this->context->session->logout();

            return $this->redirect('/login');
        }

        // The current password and first TOTP were verified.
        $this->context->trust->establish(
            $id,
            $newVersion,
            $fresh['role'],
            true,
            'two_factor',
            $request->host,
            $request->ip,
            true
        );

        $this->context->recoveryFlash->put($id, $newVersion, $request->host, $result['recovery_codes']);
        return $this->redirect('/security');
    }

    public function manageTotp(
        Request $request,
        array $post
    ): Response {
        $user = $this->currentUser($request);

        if ($user === null) {
            return $this->redirect('/login');
        }

        if (!$this->context->csrf->valid($post['_csrf'] ?? null)) {
            return $this->context->view->error(403);
        }

        if ($this->passwordRequired($user)) {
            return $this->redirect('/profile/password');
        }

        $this->context->session->touch();

        $action = $post['operation'] ?? null;
        $password = $post['password'] ?? null;
        $code = $post['code'] ?? null;

        if (
            !in_array($action, ['disable', 'regenerate'], true)
            || !is_string($password)
            || !is_string($code)
        ) {
            return $this->context->view->error(400);
        }

        if (
            !$this->context->policy->allowsEnrollment()
            || (
                $action === 'disable'
                && !$this->context->policy->allowsDisable($user['role'])
            )
        ) {
            return $this->context->view->error(403);
        }

        $id = (int) $user['id'];
        $version = (int) $user['auth_version'];

        if ($this->context->twoFactor->isEnabled(
            $id, $version
        ) !== true) {
            return $this->redirect('/security');
        }

        $until = $this->context->profileFactorAttempt->blockedUntil(
            $request->ip, $id
        );

        if ($until > 0) {
            return $this->securityBlocked(
                $until, 'totp.blocked'
            );
        }

        // Password confirmation is mandatory.
        $result = $this->context->reauth->verify($user, $password, $request->ip);

        if ($result['status'] === 'blocked') {
            return $this->securityPage(
                    $request, $user, 'security.reauth_blocked', 429
                )->withHeader(
                    'Retry-After',
                    (string) max(1, $result['blocked_until'] - time())
                );
        }

        if ($result['status'] === 'busy') {
            return $this->securityPage(
                $request, $user, 'auth.busy', 429
            )->withHeader('Retry-After', '1');
        }

        if (
            $result['status'] !== 'ok'
            || ($result['user_id'] ?? null) !== $id
            || ($result['auth_version'] ?? null) !== $version
        ) {
            return $this->securityPage(
                $request, $user, 'security.password_invalid', 422
            );
        }

        // Do not skip the second factor on trusted networks.
        $result = $this->context->profileFactorAttempt->maintain(
            $request->ip,
            $id,
            $version,
            $code,
            $action
        );

        if ($result['status'] === 'blocked') {
            return $this->securityBlocked(
                $result['blocked_until'], 'totp.blocked'
            );
        }

        if ($result['status'] === 'busy') {
            return $this->securityPage(
                $request, $user, 'auth.busy', 429
            )->withHeader('Retry-After', '1');
        }

        if ($result['status'] === 'expired') {
            $this->context->session->logout();

            return $this->redirect('/login');
        }

        if ($result['status'] !== 'ok') {
            return $this->securityPage(
                $request, $user, 'totp.invalid', 422
            );
        }

        if ($action === 'disable') {
            $this->context->session->logout();

            return $this->redirect('/login');
        }

        $newVersion = $result['auth_version'];

        $fresh = $this->context->auth->currentUser([
            'user_id' => $id,
            'auth_version' => $newVersion,
        ],$request);

        if ($fresh === null) {
            $this->context->session->logout();

            return $this->redirect('/login');
        }

        $this->context->trust->establish(
            $id,
            $newVersion,
            $fresh['role'],
            true,
            'two_factor',
            $request->host,
            $request->ip,
            true
        );

        $this->context->recoveryFlash->put($id, $newVersion, $request->host, $result['recovery_codes']);
        return $this->redirect('/security');
    }

    private function passwordPage(array $user, string $error = '', int $status = 200): Response
    {
        return $this->context->view->render($this->context->view->translate('profile.password.title'), 'password', [
            'csrf' => $this->context->csrf->token(), 'required' => $this->passwordRequired($user),
            'min_length' => $this->context->passwordMinLength, 'max_bytes' => $this->context->passwordMaxBytes,
            'error' => $error,
        ], $status);
    }

    public function password(Request $request, ?array $post = null): Response
    {
        $user = $this->currentUser($request, $post === null);
        if ($user === null) {
            return $this->redirect('/login');
        }
        if (($user['auth_source']??null)==='ad') return $post===null?$this->redirect('/security'):$this->context->view->error(403);
        if ($post === null) {
            return $this->passwordPage($user);
        }
        if (!$this->context->csrf->valid($post['_csrf'] ?? null)) {
            return $this->context->view->error(403);
        }
        $this->context->session->touch();
        $result = $this->context->profile->changePassword($user, $request->ip, $post);
        switch ($result['status']) {
            case 'ok':
                // Revoke every prior session, including this one. TOTP remains intact.
                $this->context->session->logout();
                $this->context->log->write('PASSWORD_CHANGED', $request->ip, (int) $user['id']);
                return $this->redirect('/login');
            case 'expired':
                $this->context->session->logout();
                return $this->redirect('/login');
            case 'malformed':
                return $this->context->view->error(400);
            case 'blocked':
                return $this->passwordPage($user, 'security.reauth_blocked', 429)
                    ->withHeader('Retry-After', (string) max(1, $result['blocked_until'] - time()));
            case 'busy':
                return $this->passwordPage($user, 'auth.busy', 429)->withHeader('Retry-After', '1');
            default:
                $message = match ($result['status']) {
                    'policy' => 'profile.password.policy',
                    'mismatch' => 'profile.password.mismatch',
                    'same' => 'profile.password.same',
                    default => 'security.password_invalid',
                };
                return $this->passwordPage($user, $message, 422);
        }
    }
}
