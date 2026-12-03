<?php

declare(strict_types=1);

namespace Siberfx\RbacPermission\Rbac;

use DateTimeInterface;
use Illuminate\Database\Eloquent\Model;
use Siberfx\RbacPermission\Models\Role;
use Siberfx\RbacPermission\Models\RoleGrant;
use Siberfx\RbacPermission\Models\UserGrant;
use Siberfx\RbacPermission\Support\Grant;

/**
 * Role grants and direct (per-user) allows and denies.
 *
 * @internal
 */
final class GrantManager
{
    public function __construct(
        private readonly Context $context,
        private readonly GrantStore $grants,
        private readonly RoleManager $roles,
    ) {}

    public function grant(Role|string $role, string $permission, ?string $guard = null): RoleGrant
    {
        [$pattern, $scope, $from, $to] = $this->context->parseGrant($permission);
        $role = $role instanceof Role ? $role : $this->roles->role($role, guard: $guard);

        // A grant is one row per permission and scope; its time window is an attribute of that row.
        $window = $this->context->timeWindowsEnabled() ? ['active_from' => $from, 'active_to' => $to] : [];

        $grant = RoleGrant::query()->firstOrCreate([
            'role_id' => $role->getKey(),
            'permission' => $pattern,
            'scope' => $scope,
        ], $window);

        $changed = $grant->wasRecentlyCreated;

        if (! $changed && $window !== [] && ($grant->active_from !== $from || $grant->active_to !== $to)) {
            $grant->update($window);
            $changed = true;
        }

        $this->grants->flush();

        if ($changed) {
            $this->context->record('role.granted', $role, [
                'role' => $role->slug, 'permission' => $pattern, 'scope' => $scope,
                ...($from !== null ? ['window' => "{$from}-{$to}"] : []),
            ]);
        }

        return $grant;
    }

    public function revoke(Role|string $role, string $permission, ?string $guard = null): int
    {
        [$pattern, $scope] = $this->context->parseGrant($permission);
        $role = $role instanceof Role ? $role : $this->roles->find($role, $guard);

        $deleted = RoleGrant::query()
            ->where('role_id', $role->getKey())
            ->where('permission', $pattern)
            ->where('scope', $scope)
            ->delete();

        $this->grants->flush();

        if ($deleted > 0) {
            $this->context->record('role.revoked', $role, ['role' => $role->slug, 'permission' => $pattern, 'scope' => $scope]);
        }

        return $deleted;
    }

    public function allow(Model $user, string $permission, ?DateTimeInterface $expiresAt = null): UserGrant
    {
        return $this->direct($user, $permission, Grant::ALLOW, $expiresAt);
    }

    public function deny(Model $user, string $permission, ?DateTimeInterface $expiresAt = null): UserGrant
    {
        return $this->direct($user, $permission, Grant::DENY, $expiresAt);
    }

    public function withdraw(Model $user, string $permission): int
    {
        [$pattern, $scope] = $this->context->parseGrant($permission);

        $deleted = UserGrant::query()
            ->where('model_type', $user->getMorphClass())
            ->where('model_id', (string) $user->getKey())
            ->where('permission', $pattern)
            ->where('scope', $scope)
            ->delete();

        $this->grants->flush();

        if ($deleted > 0) {
            $this->context->record('permission.withdrawn', $user, ['permission' => $pattern, 'scope' => $scope]);
        }

        return $deleted;
    }

    private function direct(Model $user, string $input, string $effect, ?DateTimeInterface $expiresAt = null): UserGrant
    {
        [$pattern, $scope, $from, $to] = $this->context->parseGrant($input);

        $grant = UserGrant::query()->updateOrCreate([
            'model_type' => $user->getMorphClass(),
            'model_id' => (string) $user->getKey(),
            'permission' => $pattern,
            'scope' => $scope,
            'effect' => $effect,
        ], [
            'expires_at' => $expiresAt,
            ...($this->context->timeWindowsEnabled() ? ['active_from' => $from, 'active_to' => $to] : []),
        ]);

        $this->grants->flush();

        $this->context->record(
            $effect === Grant::DENY ? 'permission.denied' : 'permission.allowed',
            $user,
            [
                'permission' => $pattern, 'scope' => $scope, 'effect' => $effect, 'expires_at' => $expiresAt,
                ...($from !== null ? ['window' => "{$from}-{$to}"] : []),
            ],
        );

        return $grant;
    }
}
