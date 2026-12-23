<?php

declare(strict_types=1);

namespace ServiceDesk\Controllers;

use ServiceDesk\Core\Request;
use ServiceDesk\Core\Response;
use ServiceDesk\Services\AdminUserService;

final readonly class AdminController extends Controller
{
    private function adminUsersPage(array $actor, int $page, ?int $target, string $error = '', int $status = 200): Response
    {
        $listing = $this->context->adminUsers->listing($actor, $page, $target);
        if ($listing === null) return $this->context->view->error(403);
        if ($target !== null && $listing['selected'] === null) return $this->context->view->error(404);
        $saved = $error === '' && ($_SESSION['_sd_admin_saved'] ?? null) === (int)$actor['auth_version'];
        unset($_SESSION['_sd_admin_saved']);
        return $this->context->view->render($this->context->view->translate('admin.users.title'), 'admin-users', $listing + [
            'csrf' => $this->context->csrf->token(), 'actor' => $actor,
            'error' => $error, 'saved' => $saved, 'min_length' => $this->context->passwordMinLength,
            'max_bytes' => $this->context->passwordMaxBytes,
        ], $status);
    }

    public function adminUsers(Request $request, array $query = [], ?array $post = null): Response
    {
        $actor = $this->currentUser($request, $post === null);
        if ($actor === null) return $this->redirect('/login');
        if ($this->passwordRequired($actor)) return $this->redirect('/profile/password');
        if ($actor['role'] !== 'admin') return $this->context->view->error(403);
        $page = AdminUserService::positiveInt($query['page'] ?? '1');
        $target = array_key_exists('id', $query) ? AdminUserService::positiveInt($query['id']) : null;
        if ($page === null || (array_key_exists('id', $query) && $target === null)) return $this->context->view->error(400);
        if ($post === null) return ($query['audit'] ?? null) === '1' ? $this->redirect('/admin/audit') : $this->adminUsersPage($actor, $page, $target);
        if (!$this->context->csrf->valid($post['_csrf'] ?? null)) return $this->context->view->error(403);
        $password = $post['admin_password'] ?? null;
        if (!is_string($password)) return $this->context->view->error(400);
        $this->context->session->touch();
        $target = ($post['operation'] ?? null) === 'create' ? null : AdminUserService::positiveInt($post['target_id'] ?? null);
        $reauth = $this->context->reauth->verify($actor, $password, $request->ip);
        if ($reauth['status'] === 'expired') {
            $this->context->session->logout();
            return $this->redirect('/login');
        }
        if ($reauth['status'] === 'blocked') return $this->adminUsersPage($actor, $page, $target, 'security.reauth_blocked', 429)->withHeader('Retry-After', (string)max(1, $reauth['blocked_until'] - time()));
        if ($reauth['status'] === 'busy') return $this->adminUsersPage($actor, $page, $target, 'auth.busy', 429)->withHeader('Retry-After', '1');
        if ($reauth['status'] !== 'ok' || $reauth['user_id'] !== (int)$actor['id'] || $reauth['auth_version'] !== (int)$actor['auth_version']) return $this->adminUsersPage($actor, $page, $target, 'security.password_invalid', 422);
        $result = $this->context->adminUsers->mutate($actor, $post);
        if ($result['status'] === 'forbidden') return $this->context->view->error(403);
        if ($result['status'] === 'missing') return $this->context->view->error(404);
        if ($result['status'] === 'busy') return $this->adminUsersPage($actor, $page, $target, 'auth.busy', 429)->withHeader('Retry-After', '1');
        if ($result['status'] === 'ok' || $result['status'] === 'unchanged') {
            if ($result['status'] === 'ok' && $result['id'] === (int)$actor['id'] && ($post['operation'] ?? null) !== 'profile') {
                $this->context->session->logout();
                return $this->redirect('/login');
            }
            $_SESSION['_sd_admin_saved'] = (int)$actor['auth_version'];
            return $this->redirect('/admin/users?id=' . $result['id']);
        }
        $status = in_array($result['status'], ['conflict', 'last_admin', 'duplicate'], true) ? 409 : 422;
        return $this->adminUsersPage($actor, $page, $target, 'admin.users.' . $result['status'], $status);
    }

    private function queuesPage(array $actor, ?int $id, string $error = '', int $status = 200): Response
    {
        $listing = $this->context->queues->listing($actor, $id);
        if ($listing['status'] === 'forbidden') return $this->context->view->error(403);
        if ($listing['status'] === 'missing') return $this->context->view->error(404);
        if ($listing['status'] !== 'ok') return $this->context->view->page($this->context->view->translate('queue.title'), $this->context->view->translate('auth.busy'), 429)->withHeader('Retry-After', '1');
        $saved = $error === '' && ($_SESSION['_sd_queue_saved'] ?? null) === (int)$actor['auth_version'];
        unset($_SESSION['_sd_queue_saved']);
        return $this->context->view->render($this->context->view->translate('queue.title'), 'admin-queues', $listing + [
            'csrf' => $this->context->csrf->token(), 'error' => $error, 'saved' => $saved, 'max_bytes' => $this->context->passwordMaxBytes,
        ], $status);
    }

    public function adminQueues(Request $request, array $query = [], ?array $post = null): Response
    {
        $actor = $this->currentUser($request, $post === null);
        if ($actor === null) return $this->redirect('/login');
        if ($this->passwordRequired($actor)) return $this->redirect('/profile/password');
        if ($actor['role'] !== 'admin') return $this->context->view->error(403);
        $id = array_key_exists('id', $query) ? AdminUserService::positiveInt($query['id']) : null;
        if (array_key_exists('id', $query) && $id === null) return $this->context->view->error(400);
        if ($post === null) return $this->queuesPage($actor, $id);
        if (!$this->context->csrf->valid($post['_csrf'] ?? null)) return $this->context->view->error(403);
        $password = $post['admin_password'] ?? null;
        if (!is_string($password)) return $this->context->view->error(400);
        $op = $post['operation'] ?? null;
        if (!in_array($op, ['create', 'edit'], true)) return $this->context->view->error(400);
        $id = $op === 'edit' ? AdminUserService::positiveInt($post['id'] ?? null) : null;
        if ($op === 'edit' && $id === null) return $this->context->view->error(400);
        $this->context->session->touch();
        $reauth = $this->context->reauth->verify($actor, $password, $request->ip);
        if ($reauth['status'] === 'expired') {
            $this->context->session->logout();
            return $this->redirect('/login');
        }
        if ($reauth['status'] === 'blocked') return $this->queuesPage($actor, $id, 'security.reauth_blocked', 429)->withHeader('Retry-After', (string)max(1, $reauth['blocked_until'] - time()));
        if ($reauth['status'] === 'busy') return $this->queuesPage($actor, $id, 'auth.busy', 429)->withHeader('Retry-After', '1');
        if ($reauth['status'] !== 'ok' || $reauth['user_id'] !== (int)$actor['id'] || $reauth['auth_version'] !== (int)$actor['auth_version']) return $this->queuesPage($actor, $id, 'security.password_invalid', 422);
        $result = $this->context->queues->mutate($actor, $post);
        if ($result['status'] === 'forbidden') return $this->context->view->error(403);
        if ($result['status'] === 'missing') return $this->context->view->error(404);
        if ($result['status'] === 'busy') return $this->queuesPage($actor, $id, 'auth.busy', 429)->withHeader('Retry-After', '1');
        if (in_array($result['status'], ['ok', 'unchanged'], true)) {
            $_SESSION['_sd_queue_saved'] = (int)$actor['auth_version'];
            return $this->redirect('/admin/queues?id=' . $result['id']);
        }
        return $this->queuesPage($actor, $id, 'queue.' . $result['status'], in_array($result['status'], ['conflict','open_tickets'], true) ? 409 : 422);
    }

    private function invitationsPage(Request $request, array $actor, int $page, ?int $id, string $error = '', int $status = 200, bool $showFlash = false, bool $settingsError = false): Response
    {
        $listing = $this->context->invitations->listing($actor, $page, $id);
        if ($listing['status'] === 'forbidden') return $this->context->view->error(403);
        if ($listing['status'] === 'missing') return $this->context->view->error(404);
        if ($listing['status'] !== 'ok') return $this->context->view->page($this->context->view->translate('invite.title'), $this->context->view->translate('auth.busy'), 429)->withHeader('Retry-After', '1');
        $token = $showFlash ? $this->context->invitationFlash->take($actor, $request->host, $id) : null;
        return $this->context->view->render($this->context->view->translate('invite.title'), 'admin-invitations', $listing + [
            'csrf' => $this->context->csrf->token(), 'error' => $error,
            'settings_error' => $settingsError,
            'link' => $token === null ? null : ($request->secure ? 'https://' : 'http://') . $request->host . '/register#token=' . $token,
            'max_bytes' => $this->context->passwordMaxBytes,
        ], $status);
    }

    public function adminInvitations(Request $request, array $query = [], ?array $post = null): Response
    {
        $actor = $this->currentUser($request, $post === null);
        if ($actor === null) return $this->redirect('/login');
        if ($this->passwordRequired($actor)) return $this->redirect('/profile/password');
        if ($actor['role'] !== 'admin') return $this->context->view->error(403);
        $page = AdminUserService::positiveInt($query['page'] ?? '1');
        $id = array_key_exists('id', $query) ? AdminUserService::positiveInt($query['id']) : null;
        if ($page === null || (array_key_exists('id', $query) && $id === null)) return $this->context->view->error(400);
        if ($post === null) return $this->invitationsPage($request, $actor, $page, $id, showFlash: true);
        if (!$this->context->csrf->valid($post['_csrf'] ?? null)) return $this->context->view->error(403);
        $password = $post['admin_password'] ?? null;
        if (!is_string($password)) return $this->context->view->error(400);
        $this->context->session->touch();
        $reauth = $this->context->reauth->verify($actor, $password, $request->ip);
        if ($reauth['status'] === 'expired') {
            $this->context->session->logout();
            return $this->redirect('/login');
        }
        if ($reauth['status'] === 'blocked') return $this->invitationsPage($request, $actor, $page, $id, 'security.reauth_blocked', 429, settingsError: ($post['operation'] ?? null) === 'set_max_days')->withHeader('Retry-After', (string)max(1, $reauth['blocked_until'] - time()));
        if ($reauth['status'] === 'busy') return $this->invitationsPage($request, $actor, $page, $id, 'auth.busy', 429, settingsError: ($post['operation'] ?? null) === 'set_max_days')->withHeader('Retry-After', '1');
        if ($reauth['status'] !== 'ok' || $reauth['user_id'] !== (int)$actor['id'] || $reauth['auth_version'] !== (int)$actor['auth_version']) return $this->invitationsPage($request, $actor, $page, $id, 'security.password_invalid', 422, settingsError: ($post['operation'] ?? null) === 'set_max_days');
        $result = $this->context->invitations->mutate($actor, $post);
        if ($result['status'] === 'forbidden') return $this->context->view->error(403);
        if ($result['status'] === 'missing') return $this->context->view->error(404);
        if ($result['status'] === 'busy') return $this->invitationsPage($request, $actor, $page, $id, 'auth.busy', 429, settingsError: ($post['operation'] ?? null) === 'set_max_days')->withHeader('Retry-After', '1');
        if ($result['status'] === 'conflict') return $this->invitationsPage($request, $actor, $page, $id, 'invite.settings_conflict', 409, settingsError: true);
        if ($result['status'] !== 'ok') return $this->invitationsPage($request, $actor, $page, $id, 'invite.invalid', 422, settingsError: ($post['operation'] ?? null) === 'set_max_days');
        if (($post['operation'] ?? null) === 'set_max_days') return $this->redirect('/admin/invitations');
        if (isset($result['token'])) $this->context->invitationFlash->put($actor, $request->host, $result['id'], $result['token']);
        return $this->redirect('/admin/invitations?id=' . $result['id']);
    }
}
