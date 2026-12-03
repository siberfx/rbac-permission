<?php

declare(strict_types=1);

use Illuminate\Support\Facades\DB;
use Siberfx\RbacPermission\Facades\Rbac;

beforeEach(function () {
    config(['rbac.cache.ttl' => 3600, 'rbac.cache.store' => 'array']);
});

/** What Octane and queue workers do between requests: a fresh service, the same cache store. */
function nextRequest(): void
{
    app()->forgetScopedInstances();
    Rbac::clearResolvedInstances();
}

test('a change to a role reaches every user holding it, not only the one in hand', function () {
    Rbac::sync(['staff' => ['billing.invoice.show@own']]);
    $jane = $this->makeUser(['name' => 'Jane']);
    $john = $this->makeUser(['name' => 'John']);
    $jane->assignRole('staff');
    $john->assignRole('staff');

    // Both users' grants are now cached.
    expect(Rbac::allows('billing.invoice.edit', null, $jane))->toBeFalse()
        ->and(Rbac::allows('billing.invoice.edit', null, $john))->toBeFalse();

    nextRequest();
    Rbac::grant('staff', 'billing.invoice.edit@own');

    nextRequest();
    expect(Rbac::allows('billing.invoice.edit', null, $jane))->toBeTrue()
        ->and(Rbac::allows('billing.invoice.edit', null, $john))->toBeTrue();

    nextRequest();
    Rbac::revoke('staff', 'billing.invoice.edit@own');

    nextRequest();
    expect(Rbac::allows('billing.invoice.edit', null, $jane))->toBeFalse()
        ->and(Rbac::allows('billing.invoice.edit', null, $john))->toBeFalse();
});

test('rbac:sync invalidates the cached grants of every affected user', function () {
    config(['rbac.roles' => ['staff' => ['billing.invoice.show@own']]]);
    $this->artisan('rbac:sync')->assertSuccessful();

    $users = collect(range(1, 3))->map(function (int $i) {
        $user = $this->makeUser(['name' => "User {$i}"]);
        $user->assignRole('staff');

        return $user;
    });

    $users->each(fn ($user) => expect(Rbac::allows('billing.invoice.edit', null, $user))->toBeFalse());

    nextRequest();
    config(['rbac.roles' => ['staff' => ['billing.invoice.show@own', 'billing.invoice.edit@own']]]);
    $this->artisan('rbac:sync')->assertSuccessful();

    nextRequest();
    $users->each(fn ($user) => expect(Rbac::allows('billing.invoice.edit', null, $user))->toBeTrue());
});

test('assigning and removing a role is seen in the next request', function () {
    Rbac::sync(['staff' => ['billing.invoice.show@own']]);
    $jane = $this->makeUser(['name' => 'Jane']);

    expect(Rbac::allows('billing.invoice.show', null, $jane))->toBeFalse();

    nextRequest();
    Rbac::assign($jane, 'staff');

    nextRequest();
    expect(Rbac::allows('billing.invoice.show', null, $jane))->toBeTrue();

    nextRequest();
    Rbac::unassign($jane, 'staff');

    nextRequest();
    expect(Rbac::allows('billing.invoice.show', null, $jane))->toBeFalse();
});

test('a write made outside the Rbac API stays cached until flush()', function () {
    Rbac::sync(['staff' => ['billing.invoice.show@own']]);
    $jane = $this->makeUser(['name' => 'Jane']);
    $jane->assignRole('staff');

    expect(Rbac::allows('billing.invoice.edit', null, $jane))->toBeFalse();

    // A raw insert does not bump the cache version: this is the documented contract.
    $roleId = Rbac::role('staff')->getKey();
    DB::table(config('rbac.tables.role_grants'))->insert([
        'role_id' => $roleId, 'permission' => 'billing.invoice.edit', 'scope' => 'own',
        'created_at' => now(), 'updated_at' => now(),
    ]);

    nextRequest();
    expect(Rbac::allows('billing.invoice.edit', null, $jane))->toBeFalse();

    Rbac::flush();

    nextRequest();
    expect(Rbac::allows('billing.invoice.edit', null, $jane))->toBeTrue();
});
