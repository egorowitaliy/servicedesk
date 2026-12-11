<?php

declare(strict_types=1);

namespace ServiceDesk\Security;

use InvalidArgumentException;
use RuntimeException;

final readonly class Passwords
{
    private int $minLength;
    private int $maxBytes;
    private array $options;
    private ?string $dummy;
    private const DEFAULT_DUMMY = '$argon2id$v=19$m=32768,t=3,p=1$4JtbtFuhXBcYmor9caTgOQ$8M4hNBeiQvMXQpvG/v4kpTGDXXOVYLASduZSNkhzcAA';

    public function __construct(array $config)
    {
        $this->minLength = (int) $config['min_length'];
        $this->maxBytes = (int) $config['max_bytes'];

        $this->options = [
            'memory_cost' => (int) $config['memory_cost'],
            'time_cost' => (int) $config['time_cost'],
            'threads' => (int) $config['threads'],
        ];

        if (
            $this->minLength < 8
            || $this->maxBytes < $this->minLength
            || $this->maxBytes > 1024
            || $this->options['memory_cost'] < 19456
            || $this->options['memory_cost'] > 131072
            || $this->options['time_cost'] < 2
            || $this->options['time_cost'] > 6
            || $this->options['threads'] < 1
            || $this->options['threads'] > 4
        ) {
            throw new RuntimeException(
                'Invalid password configuration.'
            );
        }

        if (!in_array(
            'argon2id',
            password_algos(),
            true
        )) {
            throw new RuntimeException(
                'Argon2id is not available.'
            );
        }
        // An optional prepared hash is an optimization, not a configuration prerequisite.
        $dummy = $config['dummy_hash'] ?? self::DEFAULT_DUMMY;
        $this->dummy = is_string($dummy)
            && password_get_info($dummy)['algoName'] === 'argon2id'
            && !$this->needsRehash($dummy) ? $dummy : null;
    }

    private function validInput(string $password): bool
    {
        return $password !== ''
            && strlen($password) <= $this->maxBytes
            && !str_contains($password, "\0")
            && mb_check_encoding($password, 'UTF-8');
    }

    public function acceptable(string $password): bool
    {
        return $this->validInput($password)
            && mb_strlen(
                $password,
                'UTF-8'
            ) >= $this->minLength
            && preg_match('/\p{L}/u', $password) === 1
            && preg_match('/\p{Lu}/u', $password) === 1
            && preg_match('/\p{Nd}/u', $password) === 1;
    }

    public function hash(string $password): string
    {
        if (!$this->acceptable($password)) {
            throw new InvalidArgumentException(
                'Password does not meet security requirements.'
            );
        }

        return password_hash(
            $password,
            PASSWORD_ARGON2ID,
            $this->options
        );
    }

    public function verify(
        string $password,
        string $hash
    ): bool {
        if (!$this->validInput($password)) {
            return false;
        }

        return password_verify($password, $hash);
    }

    // Unknown or syntactically invalid login: never return an authentication result.
    // Use one operation at the current cost even without a prepared dummy hash.
    public function burnDummy(string $password): void
    {
        if (!$this->validInput($password)) return;
        if ($this->dummy !== null) {
            password_verify($password, $this->dummy);
        } else {
            password_hash($password, PASSWORD_ARGON2ID, $this->options);
        }
    }

    public function dummyHash(): ?string
    {
        return $this->dummy;
    }

    public function needsRehash(string $hash): bool
    {
        return password_needs_rehash(
            $hash,
            PASSWORD_ARGON2ID,
            $this->options
        );
    }
}
