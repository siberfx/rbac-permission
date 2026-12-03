<?php

declare(strict_types=1);

use Illuminate\Support\Facades\DB;
use Siberfx\RbacPermission\Exceptions\InvalidPermission;
use Siberfx\RbacPermission\Facades\Rbac;
use Siberfx\RbacPermission\Models\Role;
use Siberfx\RbacPermission\Tests\Fixtures\Admin;

/*
 | Edge cases of the decision and management paths that the feature tests do
 | not reach on their own.
 */

beforeEach(function () {
    $this->user = $this->makeUser(['name' => 'Jane']);
});

test('without a signed-in user, permissionsOf is empty and the gate stays out of it', function () {
    expect(Rbac::permissionsOf())->toBe([])
        ->and(Rbac::gate('billing.invoice.show', 'not a model'))->toBeNull();
});

test('a gate argument that is not a model is ignored as the subject', function () {
    Rbac::grant('staff', 'billing.invoice.show@own');
    $this->user->assignRole('staff');

    expect(Rbac::gate('billing.invoice.show', $this->user, ['a string']))->toBeTrue();
});

test('widestScope skips denies and keeps looking for the widest allow', function () {
    Rbac::grant('staff', 'billing.invoice.show@own');
    Rbac::grant('lead', 'billing.invoice.show@tenant');
    $this->user->denyPermission('billing.invoice.show@team');
    $this->user->assignRole('staff');
    $this->user->assignRole('lead');

    expect(Rbac::widestScope('billing.invoice.show', $this->user))->toBe('tenant');
});

test('explain names the user and subject and lists each role once', function () {
    Rbac::grant('staff', 'billing.invoice.show@own');
    Rbac::grant('staff', 'billing.*@own');
    $this->user->assignRole('staff');
    $invoice = $this->makeInvoice(['user_id' => $this->user->id]);

    $result = Rbac::explain('billing.invoice.show', $invoice, $this->user);

    expect($result['permission'])->toBe('billing.invoice.show')
        ->and($result['user'])->toBe($this->user->getMorphClass().'#'.$this->user->id)
        ->and($result['subject'])->toBe('Invoice#'.$invoice->id)
        ->and($result['roles'])->toBe(['staff'])
        ->and($result['decision'])->toBe('allow');
});

test('unknown permissions are refused by explain and widestScope too', function () {
    expect(fn () => Rbac::explain('nope.nope.nope', null, $this->user))->toThrow(InvalidPermission::class)
        ->and(fn () => Rbac::widestScope('nope.nope.nope', $this->user))->toThrow(InvalidPermission::class);
});

test('grant strings are trimmed', function () {
    Rbac::grant('staff', '  billing.invoice.show@team  ');
    $this->user->assignRole('staff');

    expect(Rbac::widestScope('billing.invoice.show', $this->user))->toBe('team')
        ->and(Rbac::canGrant($this->user, ' billing.invoice.show@own '))->toBeTrue();
});

test('an unknown scope is refused when granting', function () {
    expect(fn () => Rbac::grant('staff', 'billing.invoice.show@planet'))->toThrow(InvalidPermission::class);
});

test('role() uses the given name, description and rank, or a headline of the slug', function () {
    $named = Rbac::role('ops-lead', 'Operations lead', 'Runs the night shift', 42);
    $plain = Rbac::role('night-shift');

    expect([$named->name, $named->description, $named->rank])->toBe(['Operations lead', 'Runs the night shift', 42])
        ->and([$plain->name, $plain->description, $plain->rank])->toBe(['Night Shift', null, 0]);
});

test('sync writes ranks from config and prune removes grants and assignments of dropped roles', function () {
    config(['rbac.ranks' => ['staff' => 10, 'old' => 5]]);
    Rbac::sync(['staff' => ['billing.invoice.show@own'], 'old' => ['billing.invoice.edit@own']]);
    $this->user->assignRole('old');

    expect(Role::query()->where('slug', 'staff')->value('rank'))->toBe(10);

    Rbac::sync(['staff' => ['billing.invoice.show@own']], prune: true);

    expect(Role::query()->where('slug', 'old')->exists())->toBeFalse()
        ->and(DB::table(config('rbac.tables.role_assignments'))->count())->toBe(0)
        ->and(DB::table(config('rbac.tables.role_grants'))->where('permission', 'billing.invoice.edit')->count())->toBe(0)
        ->and($this->user->hasPermission('billing.invoice.edit'))->toBeFalse();
});

test('sync without prune leaves roles that are not listed', function () {
    Rbac::sync(['staff' => [], 'old' => []]);

    expect(Rbac::sync(['staff' => []])['pruned'])->toBe(0)
        ->and(Role::query()->where('slug', 'old')->exists())->toBeTrue();
});

test('assignMany counts each user once and ignores repeated ids', function () {
    Rbac::role('staff');
    $john = $this->makeUser(['name' => 'John']);

    expect(Rbac::assignMany([$this->user->id, $john->id, $this->user->id], 'staff'))->toBe(2);
});

test('a role held by nobody is reported once per real removal', function () {
    Rbac::role('staff');

    expect(Rbac::unassign($this->user, 'staff'))->toBe(0);

    $this->user->assignRole('staff');

    expect(Rbac::unassign($this->user, 'staff'))->toBe(1);
});

test('rankOf reads only roles of the user\'s own guard and only active ones', function () {
    Rbac::role('staff', rank: 10);
    Rbac::role('boss', rank: 90);
    $this->user->assignRole('staff');
    $this->user->assignRole('boss', expiresAt: now()->subMinute());

    expect(Rbac::rankOf($this->user))->toBe(10);
});

test('a user signed in on another configured guard is the current user', function () {
    config(['rbac.guards' => ['admin' => ['roles' => ['ops' => ['ops.cache.run@global']]]]]);
    Rbac::sync(['ops' => ['ops.cache.run@global']], guard: 'admin');
    $admin = Admin::query()->create(['name' => 'Root']);
    Rbac::assign($admin, 'ops');

    $this->actingAs($admin, 'admin');

    expect(Rbac::allows('ops.cache.run'))->toBeTrue();
});

test('an empty console user id means no console actor', function () {
    config(['rbac.console.user_id' => '']);

    expect(Rbac::consoleActor())->toBeNull();

    config(['rbac.console.user_id' => (string) $this->user->id]);

    expect(Rbac::consoleActor()?->is($this->user))->toBeTrue();
});

test('the subject of a check must be a model or null', function () {
    expect(fn () => Rbac::allows('billing.invoice.show', 'invoice-1', $this->user))
        ->toThrow(InvalidArgumentException::class, 'must be an Eloquent model');
});

test('a time_windows block without "enabled" keeps windows off', function () {
    config(['rbac.time_windows' => ['timezone' => 'UTC']]);

    expect(fn () => Rbac::grant('staff', 'billing.invoice.show@own|09:00-18:00'))
        ->toThrow(InvalidArgumentException::class, 'rbac.time_windows.enabled is false');
});
