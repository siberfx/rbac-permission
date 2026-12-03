<?php

declare(strict_types=1);

use Illuminate\Support\Facades\DB;
use Siberfx\RbacPermission\Facades\Rbac;
use Siberfx\RbacPermission\Rbac as RbacService;

/*
 | Regression checks for the permission read path on a large catalog: 200 permissions,
 | a role with a few grants. The query count must not grow with the catalog, and the
 | time is bounded generously so the test stays stable on slow CI runners.
 */

beforeEach(function () {
    $modules = ['alpha', 'beta', 'gamma', 'delta', 'epsilon', 'zeta', 'eta', 'theta', 'iota', 'kappa',
        'lambda', 'mu', 'nu', 'xi', 'omicron', 'pi', 'rho', 'sigma', 'tau', 'upsilon'];

    $verbs = ['show', 'create', 'edit', 'delete', 'export', 'approve', 'reject', 'archive', 'restore', 'print'];

    config([
        'rbac.verbs' => $verbs,
        'rbac.modules' => collect($modules)
            ->mapWithKeys(fn (string $module) => [$module => ['label' => ucfirst($module), 'resources' => ['item' => $verbs]]])
            ->all(),
    ]);

    $this->app->forgetInstance(RbacService::class);
});

test('the catalog really holds 200 permissions', function () {
    expect(Rbac::catalog()->permissions())->toHaveCount(200);
});

test('permissionsOf returns the granted permissions with their widest scope', function () {
    $user = $this->makeUser();

    Rbac::role('staff');
    Rbac::grant('staff', 'alpha.*');
    Rbac::grant('staff', 'beta.item.show@team');
    $user->assignRole('staff');

    $permissions = Rbac::permissionsOf($user);

    expect($permissions)->toHaveCount(11)
        ->and($permissions['beta.item.show'])->toBe('team')
        ->and($permissions['alpha.item.edit'])->toBe('own');
});

test('permissionsOf runs a fixed number of queries whatever the catalog size', function () {
    $user = $this->makeUser();

    Rbac::role('staff');
    Rbac::grant('staff', 'alpha.*');
    $user->assignRole('staff');

    DB::enableQueryLog();
    Rbac::permissionsOf($user);
    $queries = count(DB::getQueryLog());
    DB::disableQueryLog();

    // Grants are loaded once per user (role grants and direct grants), never once per permission.
    expect($queries)->toBeLessThanOrEqual(3);
});

test('permissionsOf over 200 permissions stays well inside a generous time budget', function () {
    $user = $this->makeUser();

    Rbac::role('staff');
    Rbac::grant('staff', 'alpha.*');
    Rbac::grant('staff', 'gamma.item.*@team');
    $user->assignRole('staff');

    $start = hrtime(true);
    Rbac::permissionsOf($user);
    $milliseconds = (hrtime(true) - $start) / 1_000_000;

    expect($milliseconds)->toBeLessThan(1000);
});
