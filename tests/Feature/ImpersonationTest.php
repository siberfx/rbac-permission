<?php

declare(strict_types=1);

use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Route;
use Siberfx\RbacPermission\Exceptions\ImpersonationDenied;
use Siberfx\RbacPermission\Facades\Rbac;

beforeEach(function () {
    config(['rbac.impersonation' => ['enabled' => true, 'permission' => null, 'max_minutes' => 60]]);

    Rbac::sync([
        'admin' => ['admin.user.edit@tenant', 'billing.*@tenant'],
        'staff' => ['billing.invoice.show@own'],
    ]);
    Rbac::role('admin')->update(['rank' => 80]);
    Rbac::role('staff')->update(['rank' => 10]);

    $this->admin = $this->makeUser(['name' => 'Admin']);
    $this->admin->assignRole('admin');
    $this->jane = $this->makeUser(['name' => 'Jane']);
    $this->jane->assignRole('staff');

    $this->actingAs($this->admin);
});

test('the actor acts as the target until stopped, then is signed back in', function () {
    Rbac::impersonate($this->admin, $this->jane);

    expect(auth()->id())->toBe($this->jane->id)
        ->and(Rbac::isImpersonating())->toBeTrue()
        ->and(Rbac::impersonator()?->is($this->admin))->toBeTrue()
        // Checks now see the target's permissions, not the actor's.
        ->and(Rbac::allows('billing.invoice.delete'))->toBeFalse();

    $actor = Rbac::stopImpersonating();

    expect($actor?->is($this->admin))->toBeTrue()
        ->and(auth()->id())->toBe($this->admin->id)
        ->and(Rbac::isImpersonating())->toBeFalse();
});

test('changes made while impersonating are recorded with the real actor', function () {
    config(['rbac.audit.enabled' => true]);
    Rbac::impersonate($this->admin, $this->jane);

    Rbac::allow($this->jane, 'billing.invoice.edit@own');

    $row = DB::table('rbac_audit_logs')->where('action', 'permission.allowed')->first();

    expect($row->actor_id)->toBe((string) $this->admin->id)
        ->and(json_decode($row->properties, true)['impersonating'])->toBe('web#'.$this->jane->id)
        ->and(DB::table('rbac_audit_logs')->where('action', 'impersonation.started')->value('actor_id'))->toBe((string) $this->admin->id);
});

test('an impersonation ends by itself once it expires', function () {
    Rbac::impersonate($this->admin, $this->jane, now()->addMinutes(5));

    $this->travel(6)->minutes();

    expect(Rbac::impersonator())->toBeNull()
        ->and(auth()->id())->toBe($this->admin->id);
});

test('max_minutes applies when no expiry is given', function () {
    config(['rbac.impersonation.max_minutes' => 1]);
    Rbac::impersonate($this->admin, $this->jane);

    $this->travel(2)->minutes();

    expect(Rbac::isImpersonating())->toBeFalse();
});

test('the web middleware ends an expired impersonation before the request runs', function () {
    Route::middleware('rbac.impersonation')->get('/whoami', fn () => (string) auth()->id());

    Rbac::impersonate($this->admin, $this->jane, now()->addMinute());
    $this->get('/whoami')->assertSee((string) $this->jane->id);

    $this->travel(2)->minutes();
    $this->get('/whoami')->assertSee((string) $this->admin->id);
});

test('only an actor who outranks the target may impersonate', function () {
    expect(Rbac::canImpersonate($this->jane, $this->admin))->toBeFalse()
        ->and(Rbac::canImpersonate($this->admin, $this->admin))->toBeFalse()
        ->and(Rbac::canImpersonate($this->admin, $this->jane))->toBeTrue();

    expect(fn () => Rbac::impersonate($this->jane, $this->admin))->toThrow(ImpersonationDenied::class);
});

test('the configured permission is required on the target', function () {
    config(['rbac.impersonation.permission' => 'admin.user.delete']);

    expect(Rbac::canImpersonate($this->admin, $this->jane))->toBeFalse();

    config(['rbac.impersonation.permission' => 'admin.user.edit']);

    expect(Rbac::canImpersonate($this->admin, $this->jane))->toBeTrue();
});

test('impersonation is refused while the feature is off', function () {
    config(['rbac.impersonation.enabled' => false]);

    expect(fn () => Rbac::impersonate($this->admin, $this->jane))
        ->toThrow(ImpersonationDenied::class, 'disabled');
});
