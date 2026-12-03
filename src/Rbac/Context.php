<?php

declare(strict_types=1);

namespace Siberfx\RbacPermission\Rbac;

use Illuminate\Contracts\Cache\Factory as CacheFactory;
use Illuminate\Contracts\Cache\Repository as CacheRepository;
use Illuminate\Database\Connection;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Query\Builder as QueryBuilder;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\DB;
use InvalidArgumentException;
use Siberfx\RbacPermission\Events\RbacChanged;
use Siberfx\RbacPermission\Exceptions\InvalidPermission;
use Siberfx\RbacPermission\Scopes\ScopeRegistry;
use Siberfx\RbacPermission\Scopes\Unrestricted;
use Siberfx\RbacPermission\Support\Catalog;
use Siberfx\RbacPermission\Support\PermissionKey;

/**
 * Configuration, connection, guards and other helpers shared by the parts of Rbac.
 *
 * @internal
 */
final class Context
{
    public function __construct(
        public readonly Catalog $catalog,
        public readonly ScopeRegistry $scopes,
        private readonly CacheFactory $cache,
    ) {}

    /**
     * The connection for every RBAC table: rbac.connection, or the default connection.
     */
    public function db(): Connection
    {
        return DB::connection(config('rbac.connection'));
    }

    public function table(string $key): string
    {
        return (string) config("rbac.tables.{$key}");
    }

    public function store(): CacheRepository
    {
        return $this->cache->store(config('rbac.cache.store'));
    }

    public function defaultGuard(): string
    {
        return (string) config('auth.defaults.guard', 'web');
    }

    /**
     * The guard a user model authenticates with. Models that define rbacGuard() (the HasRbac trait does) choose their own.
     */
    public function guardOf(Model $user): string
    {
        return method_exists($user, 'rbacGuard') ? (string) $user->rbacGuard() : $this->defaultGuard();
    }

    /**
     * A setting for a guard. The default guard reads the top-level key (roles, ranks);
     * other guards read rbac.guards.{guard}.{key}.
     *
     * @return array<string, mixed>
     */
    public function guardSetting(string $guard, string $key): array
    {
        return $guard === $this->defaultGuard()
            ? (array) config("rbac.{$key}", [])
            : (array) config("rbac.guards.{$guard}.{$key}", []);
    }

    /**
     * The user model a guard authenticates, read from its auth provider.
     * Defaults to the default guard; falls back to auth.providers.users.model.
     *
     * @return class-string<Model>
     */
    public function userModel(?string $guard = null): string
    {
        $guard ??= $this->defaultGuard();
        $provider = config("auth.guards.{$guard}.provider");
        $model = $provider ? config("auth.providers.{$provider}.model") : null;

        return (string) ($model ?? config('auth.providers.users.model'));
    }

    /**
     * The user that console commands run as (see config('rbac.console')).
     */
    public function consoleActor(): ?Model
    {
        $resolver = config('rbac.console.resolver');

        if (is_callable($resolver)) {
            $user = $resolver();

            return $user instanceof Model ? $user : null;
        }

        $id = config('rbac.console.user_id');

        if ($id === null || $id === '') {
            return null;
        }

        $class = $this->userModel(config('rbac.console.guard'));

        return $class::query()->find($id);
    }

    public function currentUser(): ?Model
    {
        // The default guard first, then every guard named in rbac.guards.
        foreach (array_unique([$this->defaultGuard(), ...array_keys((array) config('rbac.guards', []))]) as $guard) {
            $user = auth($guard)->user();

            if ($user instanceof Model) {
                return $user;
            }
        }

        return null;
    }

    /**
     * Announce a change. The actor is the explicit one when given, otherwise the authenticated user.
     *
     * @param  array<string, mixed>  $details
     */
    public function record(string $action, ?Model $subject, array $details = [], ?Model $actor = null): void
    {
        event(new RbacChanged($action, $actor ?? $this->currentUser(), $subject, $details));
    }

    /**
     * Parse "permission@scope" and check both halves against the catalog and the scopes.
     *
     * @return array{0: string, 1: string} [pattern, scope]
     */
    public function parseGrant(string $input): array
    {
        [$pattern, $scope] = PermissionKey::parse($input, (string) config('rbac.default_scope', 'own'));

        $this->scopes->assertKnown($scope);
        $this->catalog->assertGrantable($pattern);

        return [$pattern, $scope];
    }

    public function assertKnown(string $permission): void
    {
        if (! $this->catalog->has($permission)) {
            throw new InvalidPermission("Permission [{$permission}] is not in the rbac.modules catalog.");
        }
    }

    public function asSubject(mixed $subject): ?Model
    {
        if ($subject === null || $subject instanceof Model) {
            return $subject;
        }

        throw new InvalidArgumentException('The subject of a permission check must be an Eloquent model or null.');
    }

    /**
     * Does the scope reach every record? True for "global" and any scope marked Unrestricted.
     */
    public function isUnrestricted(string $scope): bool
    {
        return $this->scopes->get($scope) instanceof Unrestricted;
    }

    /**
     * Keep rows that have no expiry or whose expiry is still in the future.
     */
    public function whereActive(QueryBuilder $query, string $column): QueryBuilder
    {
        return $query->where(fn ($q) => $q->whereNull($column)->orWhere($column, '>', now()));
    }

    public function timestamp(mixed $value): ?int
    {
        return $value === null ? null : Carbon::parse($value)->getTimestamp();
    }
}
