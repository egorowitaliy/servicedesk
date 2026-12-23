<?php

declare(strict_types=1);

namespace ServiceDesk\Services;

use ServiceDesk\Repositories\UserRepository;
use ServiceDesk\Security\Passwords;

final readonly class ProfileService
{
    public const CONTACT_LIMITS = [
        'department' => 200, 'office' => 100, 'phone' => 64, 'email' => 254,
    ];

    public function __construct(
        private UserRepository $users,
        private Passwords $passwords,
        private ReauthService $reauth
    ) {
    }

    public const NAME_LIMIT = 200;

    public static function fullName(mixed $value): ?string
    {
        if (!is_string($value) || strlen($value) > self::NAME_LIMIT * 4
            || preg_match('//u', $value) !== 1 || preg_match('/\p{Cc}/u', $value) === 1) {
            return null;
        }
        $value = trim($value);
        return $value !== '' && preg_match('/\S/u', $value) === 1
            && mb_strlen($value, 'UTF-8') <= self::NAME_LIMIT ? $value : null;
    }

    public static function contacts(array $post): ?array
    {
        $fields = self::contactFields($post);
        $theme = $post['theme'] ?? null;
        if ($fields === null || !in_array($theme, ['system', 'light', 'dark'], true)) {
            return null;
        }
        return $fields + ['theme' => $theme];
    }

    public static function contactFields(array $post): ?array
    {
        $fields = [];
        foreach (self::CONTACT_LIMITS as $field => $limit) {
            $value = $post[$field] ?? null;
            if (!is_string($value) || strlen($value) > $limit * 4
                || preg_match('//u', $value) !== 1
                || preg_match('/\p{Cc}/u', $value) === 1) {
                return null;
            }
            $value = trim($value);
            if (mb_strlen($value, 'UTF-8') > $limit) {
                return null;
            }
            $fields[$field] = $value;
        }
        if ($fields['email'] !== ''
            && (strlen($fields['email']) > 254
                || filter_var($fields['email'], FILTER_VALIDATE_EMAIL) === false)) {
            return null;
        }
        return $fields;
    }

    public function update(array $user, array $post): array
    {
        $fields = self::contacts($post);
        $name = self::fullName($post['full_name'] ?? null);
        if ($fields === null || $name === null) {
            return ['status' => 'invalid'];
        }
        $stamp = $post['profile_stamp'] ?? null;
        if (!is_string($stamp) || !preg_match('/\A[0-9a-f]{64}\z/', $stamp)) return ['status'=>'conflict'];
        return ['status' => $this->users->updateProfile(
            (int) $user['id'], (int) $user['auth_version'], $fields + ['full_name' => $name], $stamp
        )];
    }

    public function changePassword(array $user, string $ip, array $post): array
    {
        if (($user['auth_source']??null)==='ad') return ['status'=>'expired'];
        $old = $post['password'] ?? null;
        $new = $post['new_password'] ?? null;
        $confirm = $post['confirm_password'] ?? null;
        if (!is_string($old) || !is_string($new) || !is_string($confirm)) {
            return ['status' => 'malformed'];
        }
        if (!$this->passwords->acceptable($new)) {
            return ['status' => 'policy'];
        }
        if (!hash_equals($new, $confirm)) {
            return ['status' => 'mismatch'];
        }
        $result = $this->reauth->verify($user, $old, $ip);
        if ($result['status'] !== 'ok') {
            return $result;
        }
        if ($result['user_id'] !== (int) $user['id']
            || $result['auth_version'] !== (int) $user['auth_version']) {
            return ['status' => 'expired'];
        }
        if (hash_equals($old, $new)) {
            return ['status' => 'same'];
        }
        $hash = $this->passwords->hash($new);
        return ['status' => $this->users->changePassword(
            (int) $user['id'], (int) $user['auth_version'], $hash
        ) ? 'ok' : 'expired'];
    }
}
