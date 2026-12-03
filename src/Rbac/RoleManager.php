<?php

declare(strict_types=1);

namespace Siberfx\RbacPermission\Rbac;

use DateTimeInterface;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\MorphToMany;
use Illuminate\Support\Str;
use InvalidArgumentException;
use Siberfx\RbacPermission\Exceptions\RoleAssignmentDenied;
use Siberfx\RbacPermission\Models\Role;
use Siberfx\RbacPermission\Models\RoleGrant;
use Siberfx\RbacPermission\Support\PermissionKey;

/**
 * Roles, ranks, assignments, roles-as-code sync and the role matrix.
 *
 * @internal
 */
final class RoleManager
{
    public function __construct(
        private readonly Context $context,
        private readonly GrantStore $grants,
        private readonly RoleInheritance $inheritance,
    ) {}

    public function role(string $slug, ?string $name = null, ?string $description = null, ?int $rank = null, ?string $guard = null): Role
    {
        if (! preg_match('/^[a-z][a-z0-9_-]*$/', $slug)) {
            throw new InvalidArgumentException("Invalid role slug [{$slug}].");
        }

        $guard ??= $this->context->defaultGuard();

        return Role::query()->firstOrCreate(
            ['slug' => $slug, 'guard' => $guard],
            ['name' => $name ?? Str::headline($slug), 'description' => $description, 'rank' => $rank ?? 0],
        );
    }

    public function find(string $slug, ?string $guard = null): Role
    {
        $guard ??= $this->context->defaultGuard();

        return Role::query()->where('slug', $slug)->where('guard', $guard)->first()
            ?? throw new InvalidArgumentException("Role [{$slug}] does not exist for guard [{$guard}]. Create it with Rbac::role() or rbac:sync.");
    }

    /**
     * The highest rank among the roles the user holds in their guard, or null when they hold none.
     */
    public function rankOf(Model $user): ?int
    {
        $context = $this->context;

        $rank = $context->whereActive($context->db()->table($context->table('role_assignments').' as a')
            ->join($context->table('roles').' as r', 'r.id', '=', 'a.role_id')
            ->where('a.model_type', $user->getMorphClass())
            ->where('a.model_id', (string) $user->getKey())
            ->where('r.guard', $context->guardOf($user)), 'a.expires_at')
            ->max('r.rank');

        return $rank === null ? null : (int) $rank;
    }

    /**
     * May this actor assign or remove the role? Only roles strictly below their own rank.
     */
    public function canAssign(Model $actor, Role|string $role): bool
    {
        $role = $role instanceof Role ? $role : $this->find($role, $this->context->guardOf($actor));
        $rank = $this->rankOf($actor);

        return $rank !== null && $rank > (int) $role->rank;
    }

    public function assign(Model $user, Role|string $role, ?Model $by = null, ?DateTimeInterface $expiresAt = null): void
    {
        $context = $this->context;
        $role = $role instanceof Role ? $role : $this->find($role, $context->guardOf($user));
        $this->assertCanManage($by, $role);

        $table = $context->db()->table($context->table('role_assignments'));
        $key = ['role_id' => $role->getKey(), 'model_type' => $user->getMorphClass(), 'model_id' => (string) $user->getKey()];
        $existing = (clone $table)->where($key)->first(['expires_at']);

        if ($existing === null) {
            $table->insert([...$key, 'expires_at' => $expiresAt, 'created_at' => now(), 'updated_at' => now()]);
        } elseif ($context->timestamp($existing->expires_at) === $expiresAt?->getTimestamp()) {
            // Already held with the same expiry: nothing to write or record.
            return;
        } else {
            // Re-assigning replaces the expiry: no date makes the role permanent again.
            $table->where($key)->update(['expires_at' => $expiresAt, 'updated_at' => now()]);
        }

        $this->grants->flush();

        $context->record('role.assigned', $user, ['role' => $role->slug, 'expires_at' => $expiresAt], $by);
    }

    /**
     * @param  list<int|string>  $userIds
     * @return int the number of users that received the role
     */
    public function assignMany(array $userIds, Role|string $role, ?Model $by = null, ?DateTimeInterface $expiresAt = null): int
    {
        $role = $role instanceof Role ? $role : $this->find($role);

        $ids = array_values(array_unique($userIds));

        if ($ids === []) {
            return 0;
        }

        /** @var class-string<Model> $model */
        $model = $this->context->userModel($role->guard);
        $users = $model::query()->whereKey($ids)->get();

        $this->context->db()->transaction(function () use ($users, $role, $by, $expiresAt): void {
            foreach ($users as $user) {
                $this->assign($user, $role, $by, $expiresAt);
            }
        });

        return $users->count();
    }

    public function unassign(Model $user, Role|string $role, ?Model $by = null): int
    {
        $context = $this->context;
        $role = $role instanceof Role ? $role : $this->find($role, $context->guardOf($user));
        $this->assertCanManage($by, $role);

        $deleted = $context->db()->table($context->table('role_assignments'))
            ->where('role_id', $role->getKey())
            ->where('model_type', $user->getMorphClass())
            ->where('model_id', (string) $user->getKey())
            ->delete();

        $this->grants->flush();

        if ($deleted > 0) {
            $context->record('role.unassigned', $user, ['role' => $role->slug], $by);
        }

        return $deleted;
    }

    /**
     * Delete role assignments and direct grants whose expiry has passed. Returns the number removed.
     */
    public function pruneExpired(): int
    {
        $context = $this->context;
        $connection = $context->db();

        $assignments = $connection->table($context->table('role_assignments'))
            ->whereNotNull('expires_at')->where('expires_at', '<=', now())->delete();

        $grants = $connection->table($context->table('user_grants'))
            ->whereNotNull('expires_at')->where('expires_at', '<=', now())->delete();

        $this->grants->flush();

        if ($assignments + $grants > 0) {
            $context->record('grants.pruned', null, ['assignments' => $assignments, 'grants' => $grants]);
        }

        return $assignments + $grants;
    }

    /**
     * @param  array<string, list<string>>  $definitions
     * @return array{roles: int, grants: int, added: int, removed: int, pruned: int}
     */
    public function sync(array $definitions, bool $prune = false, ?string $guard = null): array
    {
        $context = $this->context;
        $guard ??= $context->defaultGuard();

        $parsed = [];

        foreach ($definitions as $slug => $specs) {
            $parsed[(string) $slug] = array_map(fn ($spec) => $context->parseGrant((string) $spec), (array) $specs);
        }

        // Checked before anything is written, so a bad inherits entry changes nothing.
        $this->inheritance->assertValid($guard, array_keys($parsed));

        $windows = $context->timeWindowsEnabled();

        return $context->db()->transaction(function () use ($parsed, $prune, $guard, $context, $windows) {
            $stats = ['roles' => 0, 'grants' => 0, 'added' => 0, 'removed' => 0, 'pruned' => 0];

            $ranks = (array) $context->guardSetting($guard, 'ranks');

            foreach ($parsed as $slug => $grants) {
                $role = $this->role($slug, guard: $guard);

                if (array_key_exists($slug, $ranks)) {
                    $role->update(['rank' => (int) $ranks[$slug]]);
                }

                // One row per permission and scope (the last entry wins); a changed
                // time window replaces the row.
                $wanted = [];

                foreach ($grants as [$pattern, $scope, $from, $to]) {
                    $wanted["{$pattern}@{$scope}"] = [$pattern, $scope, $from, $to];
                }

                $existing = RoleGrant::query()->where('role_id', $role->getKey())->get()
                    ->keyBy(fn (RoleGrant $grant) => "{$grant->permission}@{$grant->scope}")
                    ->all();

                $stale = array_filter(
                    $existing,
                    fn (RoleGrant $grant, string $key) => ! isset($wanted[$key])
                        || ($windows && [$grant->active_from, $grant->active_to] !== [$wanted[$key][2], $wanted[$key][3]]),
                    ARRAY_FILTER_USE_BOTH,
                );

                if ($stale !== []) {
                    RoleGrant::query()->whereKey(array_map(fn (RoleGrant $grant) => $grant->getKey(), array_values($stale)))->delete();
                    $stats['removed'] += count($stale);
                }

                foreach ($wanted as $key => [$pattern, $scope, $from, $to]) {
                    if (isset($existing[$key]) && ! isset($stale[$key])) {
                        continue;
                    }

                    RoleGrant::query()->create([
                        'role_id' => $role->getKey(),
                        'permission' => $pattern,
                        'scope' => $scope,
                        ...($windows ? ['active_from' => $from, 'active_to' => $to] : []),
                    ]);
                    $stats['added']++;
                }

                $stats['grants'] += count($wanted);
                $stats['roles']++;
            }

            if ($prune) {
                foreach (Role::query()->where('guard', $guard)->whereNotIn('slug', array_keys($parsed))->get() as $role) {
                    RoleGrant::query()->where('role_id', $role->getKey())->delete();
                    $context->db()->table($context->table('role_assignments'))->where('role_id', $role->getKey())->delete();
                    $role->delete();
                    $stats['pruned']++;
                }
            }

            $this->grants->flush();

            $context->record('roles.synced', null, $stats);

            return $stats;
        });
    }

    /**
     * @return array{roles: list<string>, rows: array<string, array<string, ?string>>}
     */
    public function matrix(?string $guard = null): array
    {
        $guard ??= $this->context->defaultGuard();
        $scopes = $this->context->scopes;
        $roles = Role::query()->where('guard', $guard)->with('grants')->orderBy('slug')->get();
        $rows = [];

        // A role's cells include the grants it inherits.
        $byRole = $roles->keyBy('slug');
        $effective = [];

        foreach ($roles as $role) {
            $effective[$role->slug] = collect($this->inheritance->lineage($guard, $role->slug))
                ->flatMap(fn (string $slug) => $byRole->has($slug) ? $byRole[$slug]->grants : [])
                ->all();
        }

        foreach ($this->context->catalog->permissions() as $key) {
            $cells = [];

            foreach ($roles as $role) {
                $best = null;

                foreach ($effective[$role->slug] as $grant) {
                    if (! array_any($this->context->patternsOf($grant->permission), fn (string $pattern) => PermissionKey::matches($pattern, $key))) {
                        continue;
                    }

                    if ($best === null || $scopes->level($grant->scope) > $scopes->level($best)) {
                        $best = $grant->scope;
                    }
                }

                $cells[$role->slug] = $best;
            }

            $rows[$key] = $cells;
        }

        return ['roles' => $roles->pluck('slug')->all(), 'rows' => $rows];
    }

    /**
     * @return MorphToMany<Role, Model>
     */
    public function rolesOf(Model $user): MorphToMany
    {
        return $user->morphToMany(Role::class, 'model', $this->context->table('role_assignments'), 'model_id', 'role_id')
            ->withPivot('expires_at');
    }

    private function assertCanManage(?Model $actor, Role $role): void
    {
        if ($actor === null || $this->canAssign($actor, $role)) {
            return;
        }

        throw new RoleAssignmentDenied($role->slug, $this->rankOf($actor));
    }
}
