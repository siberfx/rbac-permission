<?php

declare(strict_types=1);

namespace Siberfx\RbacPermission\Exceptions;

use Illuminate\Auth\Access\AuthorizationException;

/**
 * Thrown when impersonation is off, or the actor may not impersonate the target. Renders as HTTP 403.
 */
class ImpersonationDenied extends AuthorizationException {}
