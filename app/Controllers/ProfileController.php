<?php

declare(strict_types=1);

namespace ServiceDesk\Controllers;

use ServiceDesk\Core\Request;
use ServiceDesk\Core\Response;
use ServiceDesk\Services\ProfileService;

final readonly class ProfileController extends Controller
{
    private function profilePage(array $user, string $error = '', int $status = 200, bool $saved = false, ?array $draft=null): Response
    {
        return $this->context->view->render($this->context->view->translate('profile.title'), 'profile', [
            'user' => $user, 'csrf' => $this->context->csrf->token(), 'error' => $error, 'saved' => $saved, 'draft'=>$draft,
        ], $status);
    }

    public function profile(Request $request, ?array $post = null): Response
    {
        $user = $this->currentUser($request, $post === null);
        if ($user === null) {
            return $this->redirect('/login');
        }
        if ($post !== null && !$this->context->csrf->valid($post['_csrf'] ?? null)) {
            return $this->context->view->error(403);
        }
        if ($this->passwordRequired($user)) {
            return $this->redirect('/profile/password');
        }
        if ($post === null) {
            $saved = ($_SESSION['_sd_profile_saved'] ?? null) === (int) $user['auth_version'];
            unset($_SESSION['_sd_profile_saved']);
            return $this->profilePage($user, saved: $saved);
        }
        $this->context->session->touch();
        $result = $this->context->profile->update($user, $post);
        if ($result['status'] === 'invalid') {
            return $this->profilePage($user, 'profile.invalid', 422);
        }
        if ($result['status'] === 'conflict') {
            $fresh = $this->context->users->findIdentity((int)$user['id'], (int)$user['auth_version']);
            if ($fresh !== null) return $this->profilePage($fresh, 'profile.conflict', 409, draft: ProfileService::contacts($post)+['full_name'=>ProfileService::fullName($post['full_name'])]);
        }
        if ($result['status'] !== 'ok') {
            $this->context->session->logout();
            return $this->redirect('/login');
        }
        $_SESSION['_sd_profile_saved'] = (int) $user['auth_version'];
        $this->context->log->write('PROFILE_UPDATED', $request->ip, (int) $user['id']);
        return $this->redirect('/profile');
    }
}
