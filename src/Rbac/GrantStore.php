<?php

declare(strict_types=1);

namespace Siberfx\RbacPermission\Rbac;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Str;
use Siberfx\RbacPermission\Support\Grant;
use Siberfx\RbacPermission\Support\PermissionKey;

/**
 * Loads a user's grants once per request (and from the cache when rbac.cache.ttl
 * is set), and forgets them when anything changes.
 *
 * @internal
 */
final class GrantStore
{
    /** @var array<string, list<Grant>> */
    private array $memo = [];

    /**
     * Grants per user and permission key, so each pattern is matched once per request.
     *
     * @var array<string, array<string, list<Grant>>>
     */
    private array $matched = [];

    public function __construct(
        private readonly Context $context,
        private readonly RoleInheritance $inheritance,
    ) {}

    /**
     * The user's active grants whose pattern matches the permission.
     *
     * @return list<Grant>
     */
    public function matching(Model $user, string $permission): array
    {
        // Pattern matching is memoised; expiry is checked on every call, as time moves on.
        $grants = $this->matched[$this->memoKey($user)][$permission] ??= array_values(array_filter(
            $this->grantsFor($user),
            fn (Grant $grant) => PermissionKey::matches($grant->permission, $permission),
        ));

        $now = now()->getTimestamp();

        if (! $this->context->timeWindowsEnabled()) {
            return array_values(array_filter($grants, fn (Grant $grant) => $grant->isActive($now)));
        }

        $timezone = $this->context->timeWindowTimezone();

        return array_values(array_filter($grants, fn (Grant $grant) => $grant->isActive($now) && $grant->inWindow($now, $timezone)));
    }

    /**
     * Forget memoised grants. Called by every write.
     *
     * Inside a transaction the cache version is bumped only once it commits.
     * Bumping earlier would let another request load the old rows and cache
     * them under the new version. A rollback leaves the cache alone.
     */
    public function flush(): void
    {
        $this->forgetMemo();

        if ((int) config('rbac.cache.ttl', 0) > 0) {
            $this->context->db()->afterCommit(function (): void {
                $this->forgetMemo();
                $this->context->store()->forever('rbac.version', Str::random(12));
            });
        }
    }

    private function forgetMemo(): void
    {
        $this->memo = [];
        $this->matched = [];
    }

    /**
     * @return list<Grant>
     */
    private function grantsFor(Model $user): array
    {
        $key = $this->memoKey($user);

        if (isset($this->memo[$key])) {
            return $this->memo[$key];
        }

        $ttl = (int) config('rbac.cache.ttl', 0);

        $grants = $ttl > 0
            ? $this->context->store()->remember($this->cacheKey($user), $ttl, fn () => $this->load($user))
            : $this->load($user);

        // Groups are expanded after the cache, so a change to rbac.groups applies at once.
        return $this->memo[$key] = $this->context->expandGroups($grants);
    }

    /**
     * @return list<Grant>
     */
    private function load(Model $user): array
    {
        $context = $this->context;
        $connection = $context->db();
        $morph = $user->getMorphClass();
        $id = (string) $user->getKey();

        $guard = $context->guardOf($user);

        // The window columns are only read when the feature is on, so apps that have
        // not run the add_time_windows_to_rbac_grants migration keep working.
        $windows = $context->timeWindowsEnabled();

        // The roles the user holds now, then every role they inherit from.
        $assigned = $context->whereActive($connection->table($context->table('role_assignments').' as a')
            ->join($context->table('roles').' as r', 'r.id', '=', 'a.role_id')
            ->where('a.model_type', $morph)
            ->where('a.model_id', $id)
            ->where('r.guard', $guard), 'a.expires_at')
            ->get(['r.slug as role', 'a.expires_at']);

        // An inherited role lasts as long as the assignment that brought it in. When
        // several assignments reach it, it lasts until the latest expiry; never expiring wins.
        $expiryByRole = [];

        foreach ($assigned as $row) {
            $expires = $context->timestamp($row->expires_at);

            foreach ($this->inheritance->lineage($guard, (string) $row->role) as $role) {
                if (! array_key_exists($role, $expiryByRole)) {
                    $expiryByRole[$role] = $expires;
                } elseif ($expiryByRole[$role] !== null && ($expires === null || $expires > $expiryByRole[$role])) {
                    $expiryByRole[$role] = $expires;
                }
            }
        }

        $fromRoles = $expiryByRole === [] ? [] : $connection->table($context->table('role_grants').' as g')
            ->join($context->table('roles').' as r', 'r.id', '=', 'g.role_id')
            ->where('r.guard', $guard)
            ->whereIn('r.slug', array_keys($expiryByRole))
            ->get(['r.slug as role', 'g.permission', 'g.scope', ...($windows ? ['g.active_from', 'g.active_to'] : [])]);

        $direct = $context->whereActive($connection->table($context->table('user_grants'))
            ->where('model_type', $morph)
            ->where('model_id', $id), 'expires_at')
            ->get(['permission', 'scope', 'effect', 'expires_at', ...($windows ? ['active_from', 'active_to'] : [])]);

        $grants = [];

        // The expiry travels with each grant, so a cached list still drops it on time.
        foreach ($fromRoles as $row) {
            $grants[] = new Grant(
                $row->permission, $row->scope, Grant::ALLOW, 'role:'.$row->role, $expiryByRole[$row->role],
                $row->active_from ?? null, $row->active_to ?? null,
            );
        }

        foreach ($direct as $row) {
            $grants[] = new Grant(
                $row->permission, $row->scope, $row->effect, 'direct', $context->timestamp($row->expires_at),
                $row->active_from ?? null, $row->active_to ?? null,
            );
        }

        return $grants;
    }

    private function memoKey(Model $user): string
    {
        return $user->getMorphClass().':'.$user->getKey();
    }

    private function cacheKey(Model $user): string
    {
        // The prefix changes whenever Grant changes shape (v2: expiresAt, v3: time windows),
        // so entries cached by older versions are never reused.
        return 'rbac.grants.v3.'.$this->cacheVersion().'.'.$this->memoKey($user);
    }

    private function cacheVersion(): string
    {
        return $this->context->store()->rememberForever('rbac.version', fn () => Str::random(12));
    }
}
