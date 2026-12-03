<?php

declare(strict_types=1);

use Illuminate\Contracts\Cache\Factory as CacheFactory;
use Siberfx\RbacPermission\Rbac;
use Siberfx\RbacPermission\Scopes\ScopeRegistry;
use Siberfx\RbacPermission\Support\Catalog;

test('the public API of Rbac keeps every method callers rely on', function () {
    $methods = array_map(
        fn (ReflectionMethod $method) => $method->getName(),
        (new ReflectionClass(Rbac::class))->getMethods(ReflectionMethod::IS_PUBLIC),
    );

    expect($methods)->toContain(
        '__construct', 'catalog', 'scopes',
        'allows', 'denies', 'enforce', 'decision', 'decide', 'permissionsOf', 'gate', 'explain', 'canGrant', 'widestScope',
        'constrain',
        'role', 'rankOf', 'canAssign', 'canEditRole', 'grant', 'revoke', 'assign', 'assignMany', 'unassign',
        'allow', 'deny', 'withdraw', 'pruneExpired', 'sync', 'matrix',
        'consoleActor', 'userModel', 'flush', 'guardOf', 'rolesOf',
        'impersonate', 'stopImpersonating', 'impersonator', 'isImpersonating', 'canImpersonate',
    );
});

test('Rbac is still built from the catalog, the scope registry and the cache factory', function () {
    $parameters = array_map(
        fn (ReflectionParameter $parameter) => (string) $parameter->getType(),
        (new ReflectionMethod(Rbac::class, '__construct'))->getParameters(),
    );

    expect($parameters)->toBe([
        Catalog::class,
        ScopeRegistry::class,
        CacheFactory::class,
    ]);
});
