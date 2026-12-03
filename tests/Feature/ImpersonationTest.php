<?php

declare(strict_types=1);

use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Route;
use Siberfx\RbacPermission\Events\RbacChanged;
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

test('an actor of equal rank may not impersonate, and anyone with a rank may impersonate a user without roles', function () {
    $peer = $this->makeUser(['name' => 'Peer']);
    $peer->assignRole('admin');
    $nobody = $this->makeUser(['name' => 'Nobody']);
    Rbac::role('trainee')->update(['rank' => 0]);
    $trainee = $this->makeUser(['name' => 'Trainee']);
    $trainee->assignRole('trainee');

    expect(Rbac::canImpersonate($this->admin, $peer))->toBeFalse()
        ->and(Rbac::canImpersonate($trainee, $nobody))->toBeTrue()
        ->and(Rbac::canImpersonate($nobody, $trainee))->toBeFalse();
});

test('an empty permission setting means no permission is required', function () {
    config(['rbac.impersonation.permission' => '']);

    expect(Rbac::canImpersonate($this->admin, $this->jane))->toBeTrue();
});

test('an impersonation block without max_minutes ends after 60 minutes', function () {
    config(['rbac.impersonation' => ['enabled' => true]]);
    Rbac::impersonate($this->admin, $this->jane);

    $this->travel(59)->minutes();
    expect(Rbac::isImpersonating())->toBeTrue();

    $this->travel(2)->minutes();
    expect(Rbac::isImpersonating())->toBeFalse();
});

test('max_minutes null means the impersonation does not expire by itself', function () {
    config(['rbac.impersonation.max_minutes' => null]);
    Rbac::impersonate($this->admin, $this->jane);

    $this->travel(30)->days();

    expect(Rbac::isImpersonating())->toBeTrue();
});

test('starting and stopping are announced with the real actor and the expiry', function () {
    $events = [];
    Event::listen(RbacChanged::class, function ($event) use (&$events) {
        $events[] = $event;
    });
    $until = now()->addMinutes(15)->startOfSecond();

    Rbac::impersonate($this->admin, $this->jane, $until);
    Rbac::stopImpersonating();

    expect(array_map(fn ($e) => $e->action, $events))->toBe(['impersonation.started', 'impersonation.stopped'])
        ->and($events[0]->actor->is($this->admin))->toBeTrue()
        ->and($events[0]->subject->is($this->jane))->toBeTrue()
        ->and($events[0]->details['expires_at']->getTimestamp())->toBe($until->getTimestamp())
        ->and($events[1]->actor->is($this->admin))->toBeTrue()
        ->and($events[1]->subject->is($this->jane))->toBeTrue();
});

test('stopping when nothing runs returns null, and a second start is refused', function () {
    expect(Rbac::stopImpersonating())->toBeNull();

    Rbac::impersonate($this->admin, $this->jane);

    expect(fn () => Rbac::impersonate($this->admin, $this->jane))->toThrow(LogicException::class, 'already running');
});

test('while the feature is off the session is never read', function () {
    Rbac::impersonate($this->admin, $this->jane);
    config(['rbac.impersonation.enabled' => false]);

    expect(Rbac::impersonator())->toBeNull()
        ->and(Rbac::canImpersonate($this->admin, $this->jane))->toBeFalse();
});
