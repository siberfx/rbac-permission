<?php

declare(strict_types=1);

use Siberfx\RbacPermission\Facades\Rbac;

beforeEach(function () {
    config(['rbac.inherits' => ['manager' => ['staff']]]);

    Rbac::sync([
        'staff' => ['billing.invoice.show@own', 'billing.invoice.edit@own'],
        'manager' => ['billing.invoice.approve@team'],
    ]);
});

test('a manager inherits the grants of staff and keeps its own', function () {
    $user = $this->makeUser();
    $user->assignRole('manager');

    expect($user->hasPermission('billing.invoice.show'))->toBeTrue()
        ->and($user->hasPermission('billing.invoice.approve'))->toBeTrue()
        ->and($user->hasPermission('billing.invoice.delete'))->toBeFalse();
});

test('inheritance is one way: staff does not receive the grants of manager', function () {
    $user = $this->makeUser();
    $user->assignRole('staff');

    expect($user->hasPermission('billing.invoice.approve'))->toBeFalse();
});

test('inheritance is followed through several levels', function () {
    config(['rbac.inherits' => ['admin' => ['manager'], 'manager' => ['staff']]]);

    Rbac::sync([
        'staff' => ['billing.invoice.show@own'],
        'manager' => ['billing.invoice.approve@team'],
        'admin' => [],
    ]);

    $user = $this->makeUser();
    $user->assignRole('admin');

    expect($user->hasPermission('billing.invoice.show'))->toBeTrue()
        ->and($user->hasPermission('billing.invoice.approve'))->toBeTrue();
});

test('a cycle is refused by sync and nothing is written', function () {
    config(['rbac.inherits' => ['staff' => ['manager'], 'manager' => ['staff']]]);

    expect(fn () => Rbac::sync([
        'staff' => ['billing.invoice.show@own'],
        'manager' => ['billing.invoice.approve@team'],
    ]))->toThrow(InvalidArgumentException::class, 'Role inheritance cycle');

    // Back to a valid config: the refused sync must have left the earlier grants in place.
    config(['rbac.inherits' => ['manager' => ['staff']]]);

    $user = $this->makeUser();
    $user->assignRole('manager');

    expect($user->hasPermission('billing.invoice.show'))->toBeTrue();
});

test('an inherits entry naming a role that is not defined is refused', function () {
    config(['rbac.inherits' => ['manager' => ['ghost']]]);

    expect(fn () => Rbac::sync([
        'manager' => ['billing.invoice.approve@team'],
    ]))->toThrow(InvalidArgumentException::class, 'Role [ghost] appears in inherits');
});

test('an inherited grant lasts only as long as the assignment that brought it in', function () {
    $user = $this->makeUser();
    $user->assignRole('manager', expiresAt: now()->subDay());

    expect($user->hasPermission('billing.invoice.show'))->toBeFalse()
        ->and($user->hasPermission('billing.invoice.approve'))->toBeFalse();
});

test('the matrix shows inherited grants in the child role', function () {
    $matrix = Rbac::matrix();

    expect($matrix['rows']['billing.invoice.show']['manager'])->toBe('own')
        ->and($matrix['rows']['billing.invoice.show']['staff'])->toBe('own');
});
