<?php
declare(strict_types=1);
namespace ServiceDesk\Services;
interface AdDirectory
{
    /** Return verified eligible directory identity or null for failed proof; AdDenied for a known authoritative denial. */
    public function authenticate(string $sam,string $password):?array;
    /** Null is an authoritative denial for this exact GUID; transport errors throw AdUnavailable. */
    public function lookup(string $guid):?array;
    /** Yield one eligible identity or null per configured controller, without failover; transport errors throw. */
    public function readmissionObservations(string $guid):iterable;
    /** Return the identity/epoch verified on the same DC as the password bind. */
    public function reauthenticate(string $guid,string $password):?array;
}
