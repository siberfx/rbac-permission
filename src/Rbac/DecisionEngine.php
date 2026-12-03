<?php

declare(strict_types=1);

namespace Siberfx\RbacPermission\Rbac;

use Illuminate\Database\Eloquent\Model;
use Siberfx\RbacPermission\Enums\Decision;
use Siberfx\RbacPermission\Scopes\Unrestricted;
use Siberfx\RbacPermission\Support\Grant;
use Siberfx\RbacPermission\Support\PermissionKey;

/**
 * Answers "may this user do this, to this record?" from the user's grants.
 *
 * @internal
 */
final class DecisionEngine
{
    public function __construct(
        private readonly Context $context,
        private readonly GrantStore $grants,
    ) {}

    /**
     * Allow, Deny or None. A matching deny always beats an allow.
     */
    public function decision(string $permission, mixed $subject = null, ?Model $user = null): Decision
    {
        $this->context->assertKnown($permission);

        $user ??= $this->context->currentUser();

        if ($user === null) {
            return Decision::None;
        }

        $subject = $this->context->asSubject($subject);
        $matching = $this->grants->matching($user, $permission);

        foreach ($matching as $grant) {
            if ($grant->effect === Grant::DENY && $this->covers($grant, $user, $subject)) {
                return Decision::Deny;
            }
        }

        foreach ($matching as $grant) {
            if ($grant->effect === Grant::ALLOW && $this->covers($grant, $user, $subject)) {
                return Decision::Allow;
            }
        }

        return Decision::None;
    }

    /**
     * Every catalog permission the user may use, with the widest scope they hold it at.
     *
     * @return array<string, string>
     */
    public function permissionsOf(?Model $user = null): array
    {
        $user ??= $this->context->currentUser();

        if ($user === null) {
            return [];
        }

        $permissions = [];

        foreach ($this->context->catalog->permissions() as $permission) {
            $scope = $this->decision($permission, null, $user)->allowed() ? $this->widestScope($permission, $user) : null;

            if ($scope !== null) {
                $permissions[$permission] = $scope;
            }
        }

        return $permissions;
    }

    /**
     * Gate::before hook; see Rbac::gate().
     *
     * @param  array<array-key, mixed>  $arguments
     */
    public function gate(string $ability, mixed $user, array $arguments = []): ?bool
    {
        if (! $user instanceof Model || ! $this->context->catalog->has($ability)) {
            return null;
        }

        $subject = $arguments[0] ?? null;

        return match ($this->decision($ability, $subject instanceof Model ? $subject : null, $user)) {
            Decision::Allow => true,
            Decision::Deny => false,
            Decision::None => config('rbac.gate_authoritative', false) ? false : null,
        };
    }

    /**
     * Full decision trace: which roles and grants were considered and which covered the subject.
     *
     * @return array{permission: string, user: ?string, subject: ?string, decision: string, roles: list<string>, grants: list<array{grant: string, source: string, covers: bool}>}
     */
    public function explain(string $permission, mixed $subject = null, ?Model $user = null): array
    {
        $this->context->assertKnown($permission);

        $user ??= $this->context->currentUser();
        $subject = $this->context->asSubject($subject);
        $matching = $user ? $this->grants->matching($user, $permission) : [];

        $roles = [];
        $rows = [];

        foreach ($matching as $grant) {
            if (str_starts_with($grant->source, 'role:')) {
                $roles[] = substr($grant->source, 5);
            }

            $rows[] = [
                'grant' => $grant->label(),
                'source' => $grant->source,
                'covers' => $this->covers($grant, $user, $subject),
            ];
        }

        return [
            'permission' => $permission,
            'user' => $user ? $user->getMorphClass().'#'.$user->getKey() : null,
            'subject' => $subject ? class_basename($subject).'#'.$subject->getKey() : null,
            'decision' => $this->decision($permission, $subject, $user)->value,
            'roles' => array_values(array_unique($roles)),
            'grants' => $rows,
        ];
    }

    /**
     * May this actor put this permission on a role? See Rbac::canGrant().
     */
    public function canGrant(Model $actor, string $input): bool
    {
        [$input] = $this->context->splitWindow($input);
        $input = trim($input);

        // A group may be handed out only by someone who may hand out every member.
        if (str_starts_with($input, Context::GROUP_PREFIX)) {
            [$name, $scope] = PermissionKey::parse(substr($input, strlen(Context::GROUP_PREFIX)), (string) config('rbac.default_scope', 'own'));
            $members = $this->context->patternsOf(Context::GROUP_PREFIX.$name);

            return $members !== [] && array_all($members, fn (string $member) => $this->canGrant($actor, "{$member}@{$scope}"));
        }

        [$pattern, $scope] = PermissionKey::parse($input, (string) config('rbac.default_scope', 'own'));

        $keys = array_values(array_filter(
            $this->context->catalog->permissions(),
            fn (string $key) => PermissionKey::matches($pattern, $key),
        ));

        if ($keys === []) {
            return false;
        }

        $scopes = $this->context->scopes;

        foreach ($keys as $key) {
            // A deny on the key, at any scope, means the actor may not hand it out.
            if (array_any($this->grants->matching($actor, $key), fn (Grant $grant) => $grant->effect === Grant::DENY)) {
                return false;
            }

            $widest = $this->widestScope($key, $actor);

            if ($widest === null || $scopes->level($widest) < $scopes->level($scope)) {
                return false;
            }
        }

        return true;
    }

    /**
     * The widest scope the user holds for a permission, ignoring denies (e.g. "tenant").
     */
    public function widestScope(string $permission, ?Model $user = null): ?string
    {
        $this->context->assertKnown($permission);

        $user ??= $this->context->currentUser();

        if ($user === null) {
            return null;
        }

        $scopes = $this->context->scopes;
        $best = null;

        foreach ($this->grants->matching($user, $permission) as $grant) {
            if ($grant->effect !== Grant::ALLOW || ! $scopes->has($grant->scope)) {
                continue;
            }

            if ($best === null || $scopes->level($grant->scope) > $scopes->level($best)) {
                $best = $grant->scope;
            }
        }

        return $best;
    }

    /**
     * Does a grant reach this subject?
     *
     * Without a subject (a list page, a menu check) any allow counts, because the
     * list itself is then narrowed with constrain(). A deny without a subject only
     * counts when it is global, so an "own" deny never hides a whole page.
     */
    private function covers(Grant $grant, Model $user, ?Model $subject): bool
    {
        $scope = $this->context->scopes->get($grant->scope);

        if ($scope === null) {
            return false;
        }

        if ($subject === null) {
            return $grant->effect === Grant::ALLOW || $scope instanceof Unrestricted;
        }

        return $scope->covers($user, $subject);
    }
}
