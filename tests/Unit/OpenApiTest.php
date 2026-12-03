<?php

declare(strict_types=1);

use Illuminate\Routing\Route;
use Illuminate\Support\Facades\Route as Router;
use Symfony\Component\Yaml\Yaml;

/*
 | openapi.yaml must describe exactly the admin routes the package registers,
 | so it cannot fall behind routes/rbac.php.
 */

test('the OpenAPI document parses and lists every admin route', function () {
    $spec = Yaml::parseFile(__DIR__.'/../../openapi.yaml');

    expect($spec['openapi'])->toStartWith('3.');

    $documented = [];

    foreach ($spec['paths'] as $path => $operations) {
        foreach ($operations as $method => $operation) {
            $documented[$operation['operationId']] = strtoupper($method).' '.$path;
        }
    }

    $prefix = (string) config('rbac.ui.prefix', 'rbac');
    $registered = [];

    /** @var Route $route */
    foreach (Router::getRoutes()->getRoutes() as $route) {
        $name = $route->getName();

        if ($name === null || ! str_starts_with($name, 'rbac.')) {
            continue;
        }

        $method = collect($route->methods())->reject(fn (string $m) => $m === 'HEAD')->first();
        $registered[$name] = $method.' '.substr('/'.$route->uri(), strlen('/'.$prefix));
    }

    ksort($documented);
    ksort($registered);

    expect($registered)->not->toBeEmpty()
        ->and($documented)->toBe($registered);
});
