<?php
declare(strict_types=1);
namespace ServiceDesk\Services;
final class AdUnavailable extends \RuntimeException {
    public function __construct(string $message, public readonly bool $retryable=true){parent::__construct($message);}
}
