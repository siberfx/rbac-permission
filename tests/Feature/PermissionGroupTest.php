<?php

declare(strict_types=1);

use Siberfx\RbacPermission\Exceptions\InvalidPermission;
use Siberfx\RbacPermission\Facades\Rbac;

beforeEach(function () {
    config(['rbac.groups' => [
        'reports-read' => ['reports.sales.access', 'reports.sales.show'],
        'invoice-write' => ['billing.invoice.create', 'billing.invoice.edit'],
    ]]);

    $this->user = $this->makeUser();
});

test('a group grant gives every member at the grant scope', function () {
    Rbac::grant('analyst', 'group:reports-read@team');
    $this->user->assignRole('analyst');

    $permissions = Rbac::permissionsOf($this->user);
    ksort($permissions);

    expect($permissions)->toBe([
        'reports.sales.access' => 'team',
        'reports.sales.show' => 'team',
    ]);
});

test('groups work in config roles and as direct grants', function () {
    Rbac::sync(['staff' => ['group:invoice-write@own', 'billing.invoice.show@own']]);
    $this->user->assignRole('staff');
    $this->user->allowPermission('group:reports-read@own');

    expect($this->user->hasPermission('billing.invoice.edit'))->toBeTrue()
        ->and($this->user->hasPermission('reports.sales.show'))->toBeTrue()
        ->and($this->user->hasPermission('billing.invoice.delete'))->toBeFalse();
});

test('changing a group changes every holder at once', function () {
    Rbac::grant('analyst', 'group:reports-read@team');
    $this->user->assignRole('analyst');

    expect($this->user->hasPermission('reports.sales.export'))->toBeFalse();

    config(['rbac.groups.reports-read' => ['reports.sales.*']]);
    Rbac::flush();

    expect($this->user->hasPermission('reports.sales.export'))->toBeTrue();
});

test('a group removed from config grants nothing', function () {
    Rbac::grant('analyst', 'group:reports-read@team');
    $this->user->assignRole('analyst');

    config(['rbac.groups' => []]);
    Rbac::flush();

    expect(Rbac::permissionsOf($this->user))->toBe([]);
});

test('a group deny blocks every member', function () {
    Rbac::grant('staff', 'billing.invoice.*@own');
    $this->user->assignRole('staff');
    $this->user->denyPermission('group:invoice-write@global');

    expect($this->user->hasPermission('billing.invoice.edit'))->toBeFalse()
        ->and($this->user->hasPermission('billing.invoice.show'))->toBeTrue();
});

test('the matrix shows group members', function () {
    Rbac::sync(['analyst' => ['group:reports-read@team']]);

    $rows = Rbac::matrix()['rows'];

    expect($rows['reports.sales.show']['analyst'])->toBe('team')
        ->and($rows['reports.sales.export']['analyst'])->toBeNull();
});

test('only someone who may grant every member may grant the group', function () {
    $actor = $this->makeUser(['name' => 'Editor']);
    Rbac::grant('editor', 'reports.sales.show@tenant');
    $actor->assignRole('editor');

    expect(Rbac::canGrant($actor, 'group:reports-read@team'))->toBeFalse();

    Rbac::grant('editor', 'reports.sales.access@tenant');
    Rbac::flush();

    expect(Rbac::canGrant($actor, 'group:reports-read@team'))->toBeTrue()
        ->and(Rbac::canGrant($actor, 'group:reports-read@global'))->toBeFalse();
});

test('unknown groups and bad members are refused', function () {
    expect(fn () => Rbac::grant('analyst', 'group:nope@team'))->toThrow(InvalidPermission::class, 'not defined');

    config(['rbac.groups.bad' => ['ghost.thing.show']]);
    expect(fn () => Rbac::grant('analyst', 'group:bad@team'))->toThrow(InvalidPermission::class, 'matches nothing');

    config(['rbac.groups.scoped' => ['reports.sales.show@team']]);
    expect(fn () => Rbac::grant('analyst', 'group:scoped@team'))->toThrow(InvalidPermission::class, 'without a scope');
});
