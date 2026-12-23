<?php
declare(strict_types=1);
namespace ServiceDesk\Services;
/** Verified directory denial for a known object, never a password or transport failure. */
final class AdDenied extends \RuntimeException
{
    public function __construct(public readonly string $guid){parent::__construct('Directory identity not eligible');}
}
