<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Route;
use Siberfx\RbacPermission\Facades\Rbac;

beforeEach(function () {
    $this->user = $this->makeUser(['name' => 'Jane'], [10]);
    $this->invoice = $this->makeInvoice(['user_id' => $this->user->id, 'team_id' => 10, 'tenant_id' => 1]);

    Rbac::sync(['staff' => ['billing.invoice.show@own']]);
    $this->user->assignRole('staff');
});

test('an address not on ip_deny passes when there is no allow list', function () {
    config(['rbac.ip_deny' => ['10.6.6.6']]);

    $this->actingAs($this->user)
        ->withServerVariables(['REMOTE_ADDR' => '10.6.6.7'])
        ->get("/invoices/{$this->invoice->id}")
        ->assertOk();
});

test('the denial counter belongs to one user: another user is not throttled', function () {
    config(['rbac.rate_limit' => ['enabled' => true, 'max_denials' => 1, 'decay_seconds' => 60]]);
    $john = $this->makeUser(['name' => 'John'], [10]);
    $john->assignRole('staff');
    $johns = $this->makeInvoice(['user_id' => $john->id]);

    $this->actingAs($this->user)->delete("/invoices/{$this->invoice->id}")->assertForbidden();
    $this->actingAs($this->user)->delete("/invoices/{$this->invoice->id}")->assertStatus(429);

    $this->actingAs($john)->get("/invoices/{$johns->id}")->assertOk();
});

test('the denial counter belongs to one client IP', function () {
    config(['rbac.rate_limit' => ['enabled' => true, 'max_denials' => 1, 'decay_seconds' => 60]]);

    $this->actingAs($this->user)->withServerVariables(['REMOTE_ADDR' => '10.0.0.1'])
        ->delete("/invoices/{$this->invoice->id}")->assertForbidden();
    $this->actingAs($this->user)->withServerVariables(['REMOTE_ADDR' => '10.0.0.1'])
        ->get("/invoices/{$this->invoice->id}")->assertStatus(429);

    $this->actingAs($this->user)->withServerVariables(['REMOTE_ADDR' => '10.0.0.2'])
        ->get("/invoices/{$this->invoice->id}")->assertOk();
});

test('a published config without max_denials and decay_seconds uses 10 denials per 60 seconds', function () {
    config(['rbac.rate_limit' => ['enabled' => true]]);

    foreach (range(1, 10) as $ignored) {
        $this->actingAs($this->user)->delete("/invoices/{$this->invoice->id}")->assertForbidden();
    }

    $this->actingAs($this->user)->get("/invoices/{$this->invoice->id}")->assertStatus(429);

    $this->travel(59)->seconds();
    $this->actingAs($this->user)->get("/invoices/{$this->invoice->id}")->assertStatus(429);

    $this->travel(2)->seconds();
    $this->actingAs($this->user)->get("/invoices/{$this->invoice->id}")->assertOk();
});

test('a rate_limit block without "enabled" stays off', function () {
    config(['rbac.rate_limit' => ['max_denials' => 1]]);

    $this->actingAs($this->user)->delete("/invoices/{$this->invoice->id}")->assertForbidden();
    $this->actingAs($this->user)->delete("/invoices/{$this->invoice->id}")->assertForbidden();
});

test('a scoped middleware check on a parameter that is not a model fails closed', function () {
    Route::get('/raw/{code}', fn () => 'ok')->middleware('rbac:billing.invoice.show,code');

    $this->withoutExceptionHandling();

    expect(fn () => $this->actingAs($this->user)->get('/raw/abc'))
        ->toThrow(LogicException::class, 'must be bound to an Eloquent model');
});

test('a list check without a subject parameter needs only the permission', function () {
    Route::get('/list', fn () => 'list')->middleware('rbac:billing.invoice.show');

    $this->actingAs($this->user)->get('/list')->assertOk()->assertSee('list');
    $this->actingAs($this->makeUser(['name' => 'Nobody']))->get('/list')->assertForbidden();
});
