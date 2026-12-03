<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Event;
use Siberfx\RbacPermission\Events\RbacChanged;
use Siberfx\RbacPermission\Facades\Rbac;

/*
 | Every write announces exactly what changed, and a write that changes nothing
 | announces nothing. The audit log and any listener depend on both.
 */

beforeEach(function () {
    $this->events = [];
    Event::listen(RbacChanged::class, function (RbacChanged $event) {
        $this->events[] = $event;
    });

    $this->user = $this->makeUser(['name' => 'Jane']);
});

function changes(array $events, ?string $action = null): array
{
    return array_values(array_map(
        fn (RbacChanged $event) => [$event->action => $event->details],
        array_filter($events, fn (RbacChanged $event) => $action === null || $event->action === $action),
    ));
}

test('granting and revoking a role grant announce role, permission and scope', function () {
    Rbac::grant('staff', 'billing.invoice.show@team');
    Rbac::revoke('staff', 'billing.invoice.show@team');

    expect(changes($this->events))->toBe([
        ['role.granted' => ['role' => 'staff', 'permission' => 'billing.invoice.show', 'scope' => 'team']],
        ['role.revoked' => ['role' => 'staff', 'permission' => 'billing.invoice.show', 'scope' => 'team']],
    ]);
});

test('a grant that already exists, or a revoke that removes nothing, announces nothing', function () {
    Rbac::grant('staff', 'billing.invoice.show@team');
    $this->events = [];

    Rbac::grant('staff', 'billing.invoice.show@team');
    Rbac::revoke('staff', 'billing.invoice.edit@team');

    expect($this->events)->toBe([]);
});

test('a time window is part of the announcement, and changing it is announced again', function () {
    config(['rbac.time_windows.enabled' => true]);

    Rbac::grant('staff', 'billing.invoice.show@team|09:00-18:00');
    Rbac::grant('staff', 'billing.invoice.show@team|09:00-18:00');
    Rbac::grant('staff', 'billing.invoice.show@team|10:00-18:00');
    Rbac::grant('staff', 'billing.invoice.show@team|10:00-19:00');

    expect(changes($this->events))->toBe([
        ['role.granted' => ['role' => 'staff', 'permission' => 'billing.invoice.show', 'scope' => 'team', 'window' => '09:00-18:00']],
        ['role.granted' => ['role' => 'staff', 'permission' => 'billing.invoice.show', 'scope' => 'team', 'window' => '10:00-18:00']],
        ['role.granted' => ['role' => 'staff', 'permission' => 'billing.invoice.show', 'scope' => 'team', 'window' => '10:00-19:00']],
    ]);
});

test('direct allows, denies and withdrawals announce what they did', function () {
    config(['rbac.time_windows.enabled' => true]);
    $until = now()->addDay();

    Rbac::allow($this->user, 'billing.invoice.show@own');
    Rbac::deny($this->user, 'billing.invoice.delete@global|12:00-13:00', $until);
    Rbac::withdraw($this->user, 'billing.invoice.show@own');
    Rbac::withdraw($this->user, 'billing.invoice.show@own'); // nothing left: silent

    expect(changes($this->events))->toEqual([
        ['permission.allowed' => ['permission' => 'billing.invoice.show', 'scope' => 'own', 'effect' => 'allow', 'expires_at' => null]],
        ['permission.denied' => ['permission' => 'billing.invoice.delete', 'scope' => 'global', 'effect' => 'deny', 'expires_at' => $until, 'window' => '12:00-13:00']],
        ['permission.withdrawn' => ['permission' => 'billing.invoice.show', 'scope' => 'own']],
    ]);
});

test('assigning and removing a role announce the role and expiry, and only real changes', function () {
    Rbac::role('staff');
    $until = now()->addWeek()->startOfSecond();

    Rbac::assign($this->user, 'staff', expiresAt: $until);
    Rbac::assign($this->user, 'staff', expiresAt: $until); // unchanged: silent
    Rbac::unassign($this->user, 'staff');
    Rbac::unassign($this->user, 'staff'); // nothing left: silent

    expect(changes($this->events))->toEqual([
        ['role.assigned' => ['role' => 'staff', 'expires_at' => $until]],
        ['role.unassigned' => ['role' => 'staff']],
    ]);
});

test('pruning announces how many assignments and grants it removed, and nothing when none expired', function () {
    Rbac::role('staff');
    Rbac::assign($this->user, 'staff', expiresAt: now()->addMinute());
    Rbac::allow($this->user, 'billing.invoice.show@own', now()->addMinute());
    Rbac::allow($this->user, 'billing.invoice.edit@own', now()->addMinute());
    $this->events = [];

    expect(Rbac::pruneExpired())->toBe(0)
        ->and($this->events)->toBe([]);

    $this->travel(2)->minutes();

    expect(Rbac::pruneExpired())->toBe(3)
        ->and(changes($this->events))->toBe([['grants.pruned' => ['assignments' => 1, 'grants' => 2]]]);
});

test('pruning counts assignments and grants separately', function () {
    Rbac::role('staff');
    Rbac::assign($this->user, 'staff', expiresAt: now()->addMinute());
    $this->travel(2)->minutes();
    $this->events = [];

    expect(Rbac::pruneExpired())->toBe(1)
        ->and(changes($this->events))->toBe([['grants.pruned' => ['assignments' => 1, 'grants' => 0]]]);
});

test('sync announces its statistics', function () {
    Rbac::sync(['staff' => ['billing.invoice.show@own', 'billing.invoice.edit@own'], 'old' => ['billing.invoice.show@own']]);
    $this->events = [];

    $stats = Rbac::sync(['staff' => ['billing.invoice.show@own', 'billing.invoice.create@own']], prune: true);

    expect($stats)->toBe(['roles' => 1, 'grants' => 2, 'added' => 1, 'removed' => 1, 'pruned' => 1])
        ->and(changes($this->events))->toBe([['roles.synced' => $stats]]);
});
