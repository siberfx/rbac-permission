<?php

declare(strict_types=1);

use Siberfx\RbacPermission\Facades\Rbac;
use Siberfx\RbacPermission\Tests\Fixtures\Invoice;

beforeEach(function () {
    $this->user = $this->makeUser(['name' => 'Jane']);
    Rbac::sync(['staff' => ['billing.invoice.show@own']]);
});

test('an allowed permission prints the decision, user, roles and grants, and exits 0', function () {
    // Role grants load before direct grants, so the table order is fixed.
    $this->user->assignRole('staff');
    $this->user->allowPermission('billing.*@own');

    $this->artisan('rbac:explain', ['permission' => 'billing.invoice.show', 'user' => $this->user->id])
        ->expectsOutput('Decision: ALLOW')
        ->expectsOutput('User: '.$this->user->getMorphClass().'#'.$this->user->id)
        ->expectsOutput('Subject: none (any record)')
        ->expectsOutput('Roles: staff')
        ->expectsTable(['Grant', 'Source', 'Covers subject'], [
            ['billing.invoice.show@own', 'role:staff', 'yes'],
            ['billing.*@own', 'direct', 'yes'],
        ])
        ->assertExitCode(0);
});

test('without any grant it says so and exits 1', function () {
    $this->artisan('rbac:explain', ['permission' => 'billing.invoice.show', 'user' => $this->user->id])
        ->expectsOutput('Decision: NONE')
        ->expectsOutput('Roles: none')
        ->expectsOutput('No grant matches this permission.')
        ->assertExitCode(1);
});

test('a subject is checked against the grant scope', function () {
    $this->user->assignRole('staff');
    $mine = $this->makeInvoice(['user_id' => $this->user->id]);
    $theirs = $this->makeInvoice(['user_id' => 999]);

    $this->artisan('rbac:explain', ['permission' => 'billing.invoice.show', 'user' => $this->user->id, '--on-model' => Invoice::class, '--on' => $mine->id])
        ->expectsOutput('Subject: Invoice#'.$mine->id)
        ->expectsOutput('Roles: staff')
        ->expectsTable(['Grant', 'Source', 'Covers subject'], [['billing.invoice.show@own', 'role:staff', 'yes']])
        ->assertExitCode(0);

    $this->artisan('rbac:explain', ['permission' => 'billing.invoice.show', 'user' => $this->user->id, '--on-model' => Invoice::class, '--on' => $theirs->id])
        ->expectsTable(['Grant', 'Source', 'Covers subject'], [['billing.invoice.show@own', 'role:staff', 'no']])
        ->assertExitCode(1);
});

test('--on-model without --on checks without a subject', function () {
    $this->user->assignRole('staff');

    $this->artisan('rbac:explain', ['permission' => 'billing.invoice.show', 'user' => $this->user->id, '--on-model' => Invoice::class])
        ->expectsOutput('Subject: none (any record)')
        ->assertExitCode(0);
});

test('an unknown subject id fails', function () {
    $this->artisan('rbac:explain', ['permission' => 'billing.invoice.show', 'user' => $this->user->id, '--on-model' => Invoice::class, '--on' => 4242])
        ->assertExitCode(1);
});
