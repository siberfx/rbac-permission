<?php

declare(strict_types=1);

use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\DB;
use Siberfx\RbacPermission\Facades\Rbac;
use Siberfx\RbacPermission\Tests\Fixtures\Invoice;

beforeEach(function () {
    config(['rbac.time_windows' => ['enabled' => true, 'timezone' => 'Europe/Istanbul']]);

    $this->user = $this->makeUser();
});

/** Istanbul is UTC+3 all year. */
function atIstanbul(string $time): void
{
    test()->travelTo(Carbon::parse("2026-12-03 {$time}", 'Europe/Istanbul'));
}

test('a role grant applies only inside its window', function () {
    Rbac::sync(['staff' => ['billing.invoice.show@own|09:00-18:00']]);
    $this->user->assignRole('staff');

    atIstanbul('08:59');
    expect($this->user->hasPermission('billing.invoice.show'))->toBeFalse();

    atIstanbul('09:00');
    expect($this->user->hasPermission('billing.invoice.show'))->toBeTrue();

    atIstanbul('17:59');
    expect($this->user->hasPermission('billing.invoice.show'))->toBeTrue();

    atIstanbul('18:00');
    expect($this->user->hasPermission('billing.invoice.show'))->toBeFalse();
});

test('a window that ends before it starts runs overnight', function () {
    Rbac::grant('night', 'ops.queue.run@global|22:00-06:00');
    $this->user->assignRole('night');

    atIstanbul('23:30');
    expect($this->user->hasPermission('ops.queue.run'))->toBeTrue();

    atIstanbul('05:59');
    expect($this->user->hasPermission('ops.queue.run'))->toBeTrue();

    atIstanbul('12:00');
    expect($this->user->hasPermission('ops.queue.run'))->toBeFalse();
});

test('a direct deny with a window blocks only during the window', function () {
    Rbac::sync(['staff' => ['billing.invoice.show@own']]);
    $this->user->assignRole('staff');
    $this->user->denyPermission('billing.invoice.show@global|12:00-13:00');

    atIstanbul('12:30');
    expect($this->user->hasPermission('billing.invoice.show'))->toBeFalse();

    atIstanbul('14:00');
    expect($this->user->hasPermission('billing.invoice.show'))->toBeTrue();
});

test('the window follows the configured timezone', function () {
    Rbac::grant('staff', 'billing.invoice.show@own|09:00-18:00');
    $this->user->assignRole('staff');

    // 07:00 UTC is 10:00 in Istanbul: inside. In UTC it would be outside.
    $this->travelTo(Carbon::parse('2026-12-03 07:00', 'UTC'));
    expect($this->user->hasPermission('billing.invoice.show'))->toBeTrue();

    config(['rbac.time_windows.timezone' => 'UTC']);
    expect($this->user->hasPermission('billing.invoice.show'))->toBeFalse();
});

test('constrain() returns nothing outside the window', function () {
    Rbac::grant('staff', 'billing.invoice.show@own|09:00-18:00');
    $this->user->assignRole('staff');
    $this->makeInvoice(['user_id' => $this->user->id]);

    atIstanbul('10:00');
    expect(Rbac::constrain(Invoice::query(), 'billing.invoice.show', $this->user)->count())->toBe(1);

    atIstanbul('20:00');
    expect(Rbac::constrain(Invoice::query(), 'billing.invoice.show', $this->user)->count())->toBe(0);
});

test('sync replaces a grant whose window changed and keeps unchanged ones', function () {
    Rbac::sync(['staff' => ['billing.invoice.show@own|09:00-18:00', 'billing.invoice.edit@own']]);

    $stats = Rbac::sync(['staff' => ['billing.invoice.show@own|08:00-20:00', 'billing.invoice.edit@own']]);

    expect($stats['added'])->toBe(1)
        ->and($stats['removed'])->toBe(1)
        ->and(DB::table(config('rbac.tables.role_grants'))->where('permission', 'billing.invoice.show')->value('active_from'))->toBe('08:00');

    expect(Rbac::sync(['staff' => ['billing.invoice.show@own|08:00-20:00', 'billing.invoice.edit@own']])['added'])->toBe(0);
});

test('grant() updates the window of an existing grant', function () {
    Rbac::grant('staff', 'billing.invoice.show@own|09:00-18:00');
    Rbac::grant('staff', 'billing.invoice.show@own|10:00-11:00');

    expect(DB::table(config('rbac.tables.role_grants'))->count())->toBe(1)
        ->and(DB::table(config('rbac.tables.role_grants'))->value('active_from'))->toBe('10:00');
});

test('explain shows the window', function () {
    Rbac::grant('staff', 'billing.invoice.show@own|09:00-18:00');
    $this->user->assignRole('staff');

    atIstanbul('10:00');
    expect(Rbac::explain('billing.invoice.show', null, $this->user)['grants'][0]['grant'])->toBe('billing.invoice.show@own|09:00-18:00');
});

test('a window is refused while the feature is off, and bad windows are refused', function () {
    config(['rbac.time_windows.enabled' => false]);

    expect(fn () => Rbac::grant('staff', 'billing.invoice.show@own|09:00-18:00'))
        ->toThrow(InvalidArgumentException::class, 'rbac.time_windows.enabled is false');

    config(['rbac.time_windows.enabled' => true]);

    expect(fn () => Rbac::grant('staff', 'billing.invoice.show@own|9-18'))->toThrow(InvalidArgumentException::class, 'Invalid time window')
        ->and(fn () => Rbac::grant('staff', 'billing.invoice.show@own|25:00-26:00'))->toThrow(InvalidArgumentException::class, 'Invalid time window')
        ->and(fn () => Rbac::grant('staff', 'billing.invoice.show@own|09:00-09:00'))->toThrow(InvalidArgumentException::class, 'same time');
});

test('with the feature off, grant loading does not read the window columns', function () {
    config(['rbac.time_windows.enabled' => false]);
    Rbac::grant('staff', 'billing.invoice.show@own');
    $this->user->assignRole('staff');

    DB::enableQueryLog();
    expect($this->user->hasPermission('billing.invoice.show'))->toBeTrue();

    expect(collect(DB::getQueryLog())->pluck('query')->implode(' '))->not->toContain('active_from');
});
