<?php
declare(strict_types=1);
namespace ServiceDesk\Services;
interface KerberosDirectory extends AdDirectory
{
    public function lookupSid(string $sid):?array;
}
