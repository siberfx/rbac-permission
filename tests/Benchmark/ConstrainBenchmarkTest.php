<?php

declare(strict_types=1);

use Siberfx\RbacPermission\Facades\Rbac;
use Siberfx\RbacPermission\Tests\Fixtures\Invoice;

/*
 | constrain() with many overlapping grants: every pattern below matches
 | billing.invoice.show, at two scopes, through several roles and direct grants.
 | The WHERE clause must grow with the number of scopes, not with the grants.
 */

beforeEach(function () {
    $this->user = $this->makeUser();

    $patterns = ['billing.*', 'billing.invoice.*', 'billing.invoice.show', 'billing.*.show', '*.invoice.show'];

    foreach (['one', 'two', 'three'] as $i => $role) {
        foreach ($patterns as $pattern) {
            Rbac::grant($role, $pattern.'@'.($i % 2 === 0 ? 'own' : 'team'));
        }

        $this->user->assignRole($role);
    }

    foreach ($patterns as $pattern) {
        $this->user->allowPermission("{$pattern}@team");
        $this->user->denyPermission("{$pattern}@own");
    }
});

test('the user really holds many matching grants', function () {
    expect(Rbac::explain('billing.invoice.show', null, $this->user)['grants'])->toHaveCount(25);
});

test('the WHERE clause has one condition per scope, however many grants match', function () {
    $sql = strtolower(Rbac::constrain(Invoice::query(), 'billing.invoice.show', $this->user)->toSql());

    // One allow per scope (own, team) and one null-safe deny (own: "user_id is null or user_id != ?").
    // Before clauses were merged per scope, the same query held user_id 20 times.
    expect(substr_count($sql, 'user_id'))->toBe(3)
        ->and(substr_count($sql, 'team_id'))->toBe(1);
});

test('constrain() stays fast with overlapping grants', function () {
    $this->makeInvoice(['user_id' => $this->user->id, 'team_id' => 10]);
    $this->makeInvoice(['user_id' => 999, 'team_id' => 10]);
    $this->makeInvoice(['user_id' => 999, 'team_id' => 99]);

    Rbac::constrain(Invoice::query(), 'billing.invoice.show', $this->user)->count(); // warm up

    $start = hrtime(true);

    foreach (range(1, 50) as $ignored) {
        $count = Rbac::constrain(Invoice::query(), 'billing.invoice.show', $this->user)->count();
    }

    $ms = (hrtime(true) - $start) / 1e6;

    // Team invoices are allowed, own invoices are denied: only the other team-10 invoice is left.
    expect($count)->toBe(1)
        ->and($ms)->toBeLessThan(2000);
});
