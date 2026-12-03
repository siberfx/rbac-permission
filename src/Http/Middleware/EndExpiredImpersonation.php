<?php

declare(strict_types=1);

namespace Siberfx\RbacPermission\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Siberfx\RbacPermission\Rbac;
use Symfony\Component\HttpFoundation\Response;

/**
 * Ends an impersonation whose time is up, before the request runs, so the
 * actor is signed back in. Added to the "web" group when
 * rbac.impersonation.enabled is true; alias "rbac.impersonation".
 */
final class EndExpiredImpersonation
{
    public function __construct(private readonly Rbac $rbac) {}

    public function handle(Request $request, Closure $next): Response
    {
        $this->rbac->impersonator();

        return $next($request);
    }
}
