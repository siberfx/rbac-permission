<?php

declare(strict_types=1);

use Siberfx\RbacPermission\Enums\Decision;
use Siberfx\RbacPermission\Exceptions\RoleAssignmentDenied;
use Siberfx\RbacPermission\Facades\Rbac;

beforeEach(function () {
    Rbac::role('staff');
    Rbac::grant('staff', 'billing.invoice.show');
});

test('assignMany gives the role to every listed user and returns the count', function () {
    $first = $this->makeUser(['name' => 'A']);
    $second = $this->makeUser(['name' => 'B']);
    $third = $this->makeUser(['name' => 'C']);

    $count = Rbac::assignMany([$first->id, $second->id], 'staff');

    expect($count)->toBe(2)
        ->and($first->hasRole('staff'))->toBeTrue()
        ->and($second->hasRole('staff'))->toBeTrue()
        ->and($third->hasRole('staff'))->toBeFalse();
});

test('assignMany skips ids that match no user and reports fewer users', function () {
    $user = $this->makeUser();

    expect(Rbac::assignMany([$user->id, 999999], 'staff'))->toBe(1);
});

test('assignMany with no ids writes nothing', function () {
    expect(Rbac::assignMany([], 'staff'))->toBe(0);
});

test('assignMany is all or nothing when the actor may not manage the role', function () {
    $actor = $this->makeUser(['name' => 'Low']);
    $first = $this->makeUser(['name' => 'A']);
    $second = $this->makeUser(['name' => 'B']);

    Rbac::role('junior', rank: 10);
    Rbac::role('admin', rank: 90);
    $actor->assignRole('junior');

    expect(fn () => Rbac::assignMany([$first->id, $second->id], 'admin', $actor))
        ->toThrow(RoleAssignmentDenied::class);

    expect($first->hasRole('admin'))->toBeFalse()
        ->and($second->hasRole('admin'))->toBeFalse();
});

test('the rbac:assign-many command assigns the role and reports the count', function () {
    $first = $this->makeUser(['name' => 'A']);
    $second = $this->makeUser(['name' => 'B']);

    $this->artisan('rbac:assign-many', ['role' => 'staff', 'userIds' => [(string) $first->id, (string) $second->id]])
        ->expectsOutputToContain('Assigned [staff] to 2 of 2 user(s).')
        ->assertExitCode(0);

    expect($second->hasRole('staff'))->toBeTrue();
});

test('HasRbac helpers answer the same as the Rbac service', function () {
    $user = $this->makeUser();
    $user->assignRole('staff');

    expect($user->hasPermission('billing.invoice.show'))->toBeTrue()
        ->and($user->hasPermission('billing.invoice.delete'))->toBeFalse()
        ->and($user->rbacDecision('billing.invoice.show'))->toBe(Decision::Allow)
        ->and($user->rbacDecision('billing.invoice.delete'))->toBe(Decision::None)
        ->and($user->rbacExplain('billing.invoice.show'))->toBe(Rbac::explain('billing.invoice.show', null, $user));
});
