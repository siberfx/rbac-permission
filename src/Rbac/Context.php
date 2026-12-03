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
use Siberfx\RbacPermission\Support\Grant;
use Siberfx\RbacPermission\Support\PermissionKey;

/**
 * Configuration, connection, guards and other helpers shared by the parts of Rbac.
 *
 * @internal
 */
final class Context
{
    /** A grant on a named permission group (rbac.groups) is stored as "group:{name}". */
    public const GROUP_PREFIX = 'group:';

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
        // While someone is impersonated, the change belongs to the real actor.
        if ($actor === null && ($impersonator = $this->impersonator()) !== null) {
            $actor = $impersonator;
            $state = (array) $this->impersonationState();
            $details['impersonating'] = $state['target_guard'].'#'.$state['target_id'];
        }

        event(new RbacChanged($action, $actor ?? $this->currentUser(), $subject, $details));
    }

    /**
     * The running impersonation from the session, or null. Never reads the
     * session while rbac.impersonation.enabled is false.
     *
     * @return array{actor_guard: string, actor_id: int|string, target_guard: string, target_id: int|string, expires_at: ?int}|null
     */
    public function impersonationState(): ?array
    {
        if (! config('rbac.impersonation.enabled', false) || ! app()->bound('session')) {
            return null;
        }

        $state = session()->get(Impersonation::SESSION_KEY);

        return is_array($state) ? $state : null;
    }

    /**
     * The real actor behind the running impersonation; null when none runs or it has expired.
     */
    public function impersonator(bool $includeExpired = false): ?Model
    {
        $state = $this->impersonationState();

        if ($state === null) {
            return null;
        }

        if (! $includeExpired && $state['expires_at'] !== null && $state['expires_at'] <= now()->getTimestamp()) {
            return null;
        }

        return $this->userModel($state['actor_guard'])::query()->find($state['actor_id']);
    }

    /**
     * Parse "permission@scope", optionally followed by a daily time window
     * ("|09:00-18:00"), and check it against the catalog and the scopes.
     *
     * @return array{0: string, 1: string, 2: ?string, 3: ?string} [pattern, scope, active from, active to]
     */
    public function parseGrant(string $input): array
    {
        [$input, $from, $to] = $this->splitWindow($input);
        $input = trim($input);
        $isGroup = str_starts_with($input, self::GROUP_PREFIX);

        [$pattern, $scope] = PermissionKey::parse(
            $isGroup ? substr($input, strlen(self::GROUP_PREFIX)) : $input,
            (string) config('rbac.default_scope', 'own'),
        );

        $this->scopes->assertKnown($scope);

        if ($isGroup) {
            $this->assertGroup($pattern);
            $pattern = self::GROUP_PREFIX.$pattern;
        } else {
            $this->catalog->assertGrantable($pattern);
        }

        return [$pattern, $scope, $from, $to];
    }

    /**
     * The patterns a stored grant permission stands for: itself, or the members
     * of a "group:{name}" grant. A group no longer in rbac.groups stands for nothing.
     *
     * @return list<string>
     */
    public function patternsOf(string $permission): array
    {
        if (! str_starts_with($permission, self::GROUP_PREFIX)) {
            return [$permission];
        }

        $members = config('rbac.groups.'.substr($permission, strlen(self::GROUP_PREFIX)));

        return is_array($members) ? array_values(array_map('strval', $members)) : [];
    }

    /**
     * Replace each group grant with one grant per member, keeping its scope,
     * effect, source, expiry and time window.
     *
     * @param  list<Grant>  $grants
     * @return list<Grant>
     */
    public function expandGroups(array $grants): array
    {
        $expanded = [];

        foreach ($grants as $grant) {
            if (! str_starts_with($grant->permission, self::GROUP_PREFIX)) {
                $expanded[] = $grant;

                continue;
            }

            foreach ($this->patternsOf($grant->permission) as $pattern) {
                $expanded[] = new Grant(
                    $pattern, $grant->scope, $grant->effect, $grant->source, $grant->expiresAt,
                    $grant->activeFrom, $grant->activeTo,
                );
            }
        }

        return $expanded;
    }

    /**
     * A group must be defined in rbac.groups, have members, and every member
     * must be a scope-less pattern that matches the catalog.
     */
    private function assertGroup(string $name): void
    {
        $members = config("rbac.groups.{$name}");

        if (! is_array($members) || $members === []) {
            throw new InvalidPermission("Permission group [{$name}] is not defined in rbac.groups.");
        }

        foreach ($members as $member) {
            $member = (string) $member;

            if (str_contains($member, '@') || ! PermissionKey::isPattern($member)) {
                throw new InvalidPermission("Member [{$member}] of permission group [{$name}] must be a permission pattern without a scope.");
            }

            $this->catalog->assertGrantable($member);
        }
    }

    /**
     * Take the "|HH:MM-HH:MM" suffix off a grant. Only accepted when rbac.time_windows is enabled.
     *
     * @return array{0: string, 1: ?string, 2: ?string} [grant without the window, active from, active to]
     */
    public function splitWindow(string $input): array
    {
        if (! str_contains($input, '|')) {
            return [$input, null, null];
        }

        [$grant, $window] = explode('|', $input, 2);

        if (preg_match('/^\s*([01]\d|2[0-3]):([0-5]\d)\s*-\s*([01]\d|2[0-3]):([0-5]\d)\s*$/', $window, $m) !== 1) {
            throw new InvalidArgumentException("Invalid time window [{$window}] in [{$input}]. Use HH:MM-HH:MM, e.g. 09:00-18:00.");
        }

        $from = "{$m[1]}:{$m[2]}";
        $to = "{$m[3]}:{$m[4]}";

        if ($from === $to) {
            throw new InvalidArgumentException("The time window in [{$input}] starts and ends at the same time.");
        }

        if (! $this->timeWindowsEnabled()) {
            throw new InvalidArgumentException("[{$input}] has a time window, but rbac.time_windows.enabled is false. Enable it after running the add_time_windows_to_rbac_grants migration.");
        }

        return [trim($grant), $from, $to];
    }

    public function timeWindowsEnabled(): bool
    {
        return (bool) config('rbac.time_windows.enabled', false);
    }

    /**
     * The timezone time windows are read in: rbac.time_windows.timezone, or app.timezone.
     */
    public function timeWindowTimezone(): string
    {
        return (string) (config('rbac.time_windows.timezone') ?? config('app.timezone', 'UTC'));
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
