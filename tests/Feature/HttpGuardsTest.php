<?php

declare(strict_types=1);

use Siberfx\RbacPermission\Facades\Rbac;

beforeEach(function () {
    $this->user = $this->makeUser(['name' => 'Jane'], [10]);
    $this->invoice = $this->makeInvoice(['user_id' => $this->user->id, 'team_id' => 10, 'tenant_id' => 1]);

    Rbac::role('staff');
    Rbac::grant('staff', 'billing.invoice.show@own');
    $this->user->assignRole('staff');
});

test('without IP lists every address is accepted', function () {
    $this->actingAs($this->user)
        ->withServerVariables(['REMOTE_ADDR' => '203.0.113.9'])
        ->get("/invoices/{$this->invoice->id}")
        ->assertOk();
});

test('an address outside ip_allow is refused with 403', function () {
    config(['rbac.ip_allow' => ['10.0.0.0/8']]);

    $this->actingAs($this->user)
        ->withServerVariables(['REMOTE_ADDR' => '203.0.113.9'])
        ->get("/invoices/{$this->invoice->id}")
        ->assertForbidden();

    $this->actingAs($this->user)
        ->withServerVariables(['REMOTE_ADDR' => '10.1.2.3'])
        ->get("/invoices/{$this->invoice->id}")
        ->assertOk();
});

test('ip_deny wins over ip_allow', function () {
    config(['rbac.ip_allow' => ['10.0.0.0/8'], 'rbac.ip_deny' => ['10.6.6.6']]);

    $this->actingAs($this->user)
        ->withServerVariables(['REMOTE_ADDR' => '10.6.6.6'])
        ->get("/invoices/{$this->invoice->id}")
        ->assertForbidden();
});

test('IPv6 ranges are supported', function () {
    config(['rbac.ip_allow' => ['2001:db8::/32']]);

    $this->actingAs($this->user)
        ->withServerVariables(['REMOTE_ADDR' => '2001:db8::1'])
        ->get("/invoices/{$this->invoice->id}")
        ->assertOk();
});

test('the IP check runs before authentication', function () {
    config(['rbac.ip_deny' => ['127.0.0.1']]);

    $this->getJson("/invoices/{$this->invoice->id}")->assertForbidden();
});

test('repeated denials are throttled with 429 when the rate limit is on', function () {
    config(['rbac.rate_limit' => ['enabled' => true, 'max_denials' => 2, 'decay_seconds' => 60]]);

    $this->actingAs($this->user)->delete("/invoices/{$this->invoice->id}")->assertForbidden();
    $this->actingAs($this->user)->delete("/invoices/{$this->invoice->id}")->assertForbidden();

    $this->actingAs($this->user)
        ->delete("/invoices/{$this->invoice->id}")
        ->assertStatus(429)
        ->assertHeader('Retry-After');

    // The throttle covers the user on every rbac route, allowed ones included, until the window passes.
    $this->actingAs($this->user)->get("/invoices/{$this->invoice->id}")->assertStatus(429);

    $this->travel(61)->seconds();

    $this->actingAs($this->user)->get("/invoices/{$this->invoice->id}")->assertOk();
});

test('allowed requests are not counted and the limit is off by default', function () {
    foreach (range(1, 15) as $ignored) {
        $this->actingAs($this->user)->delete("/invoices/{$this->invoice->id}")->assertForbidden();
    }

    config(['rbac.rate_limit' => ['enabled' => true, 'max_denials' => 2, 'decay_seconds' => 60]]);

    foreach (range(1, 5) as $ignored) {
        $this->actingAs($this->user)->get("/invoices/{$this->invoice->id}")->assertOk();
    }
});
