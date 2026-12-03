<?php

declare(strict_types=1);

namespace Siberfx\RbacPermission;

use DateTimeInterface;
use Illuminate\Contracts\Cache\Factory as CacheFactory;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\MorphToMany;
use Siberfx\RbacPermission\Enums\Decision;
use Siberfx\RbacPermission\Exceptions\PermissionDenied;
use Siberfx\RbacPermission\Models\Role;
use Siberfx\RbacPermission\Models\RoleGrant;
use Siberfx\RbacPermission\Models\UserGrant;
use Siberfx\RbacPermission\Rbac\ConstraintBuilder;
use Siberfx\RbacPermission\Rbac\Context;
use Siberfx\RbacPermission\Rbac\DecisionEngine;
use Siberfx\RbacPermission\Rbac\GrantManager;
use Siberfx\RbacPermission\Rbac\GrantStore;
use Siberfx\RbacPermission\Rbac\Impersonation;
use Siberfx\RbacPermission\Rbac\RoleInheritance;
use Siberfx\RbacPermission\Rbac\RoleManager;
use Siberfx\RbacPermission\Scopes\ScopeRegistry;
use Siberfx\RbacPermission\Support\Catalog;

/**
 * The public RBAC API (also behind the Rbac facade and the HasRbac trait).
 * The work is done by the classes in Siberfx\RbacPermission\Rbac; this class
 * wires them together and keeps the API stable.
 */
final class Rbac
{
    // The string forms of Decision, kept for decide() and existing callers.
    public const string ALLOW = Decision::Allow->value;

    public const string DENY = Decision::Deny->value;

    public const string NONE = Decision::None->value;

    private readonly Context $context;

    private readonly GrantStore $grants;

    private readonly DecisionEngine $decisions;

    private readonly ConstraintBuilder $constraints;

    private readonly RoleManager $roles;

    private readonly GrantManager $grantManager;

    private readonly Impersonation $impersonation;

    public function __construct(Catalog $catalog, ScopeRegistry $scopes, CacheFactory $cache)
    {
        $this->context = new Context($catalog, $scopes, $cache);
        $inheritance = new RoleInheritance($this->context);
        $this->grants = new GrantStore($this->context, $inheritance);
        $this->decisions = new DecisionEngine($this->context, $this->grants);
        $this->constraints = new ConstraintBuilder($this->context, $this->grants);
        $this->roles = new RoleManager($this->context, $this->grants, $inheritance);
        $this->grantManager = new GrantManager($this->context, $this->grants, $this->roles);
        $this->impersonation = new Impersonation($this->context, $this->roles, $this->decisions);
    }

    public function catalog(): Catalog
    {
        return $this->context->catalog;
    }

    public function scopes(): ScopeRegistry
    {
        return $this->context->scopes;
    }

    /* ------------------------------------------------------------------
     | Decisions
     | ------------------------------------------------------------------ */

    public function allows(string $permission, mixed $subject = null, ?Model $user = null): bool
    {
        return $this->decision($permission, $subject, $user)->allowed();
    }

    public function denies(string $permission, mixed $subject = null, ?Model $user = null): bool
    {
        return ! $this->allows($permission, $subject, $user);
    }

    public function enforce(string $permission, mixed $subject = null, ?Model $user = null): void
    {
        $decision = $this->decide($permission, $subject, $user);

        if ($decision !== self::ALLOW) {
            throw new PermissionDenied($permission, $decision);
        }
    }

    /**
     * Allow, Deny or None. A matching deny always beats an allow.
     */
    public function decision(string $permission, mixed $subject = null, ?Model $user = null): Decision
    {
        return $this->decisions->decision($permission, $subject, $user);
    }

    /**
     * The same as decision(), as a string: 'allow', 'deny' or 'none' (Rbac::ALLOW, DENY, NONE).
     */
    public function decide(string $permission, mixed $subject = null, ?Model $user = null): string
    {
        return $this->decision($permission, $subject, $user)->value;
    }

    /**
     * Every catalog permission the user may use, with the widest scope they hold it at,
     * e.g. ['billing.invoice.show' => 'team']. Decided as allows() without a record, so
     * only a global deny removes a permission. Handy for hiding buttons in a frontend.
     *
     * @return array<string, string>
     */
    public function permissionsOf(?Model $user = null): array
    {
        return $this->decisions->permissionsOf($user);
    }

    /**
     * Gate::before hook. Returns null for names outside the catalog, so other
     * gates keep working. For catalog names without a matching grant it returns
     * null too (other gates and policies decide), or false when
     * rbac.gate_authoritative is on.
     *
     * @param  array<array-key, mixed>  $arguments  the Gate arguments; the first may be the subject
     */
    public function gate(string $ability, mixed $user, array $arguments = []): ?bool
    {
        return $this->decisions->gate($ability, $user, $arguments);
    }

    /**
     * Full decision trace: which roles and grants were considered and which covered the subject.
     *
     * @return array{permission: string, user: ?string, subject: ?string, decision: string, roles: list<string>, grants: list<array{grant: string, source: string, covers: bool}>}
     */
    public function explain(string $permission, mixed $subject = null, ?Model $user = null): array
    {
        return $this->decisions->explain($permission, $subject, $user);
    }

    /**
     * May this actor put this permission on a role? They must hold every matching
     * permission at a scope at least as wide, and must not be denied any of them.
     * This stops a role editor from handing out permissions they do not have themselves.
     */
    public function canGrant(Model $actor, string $input): bool
    {
        return $this->decisions->canGrant($actor, $input);
    }

    /**
     * The widest scope the user holds for a permission, ignoring denies (e.g. "tenant").
     */
    public function widestScope(string $permission, ?Model $user = null): ?string
    {
        return $this->decisions->widestScope($permission, $user);
    }

    /* ------------------------------------------------------------------
     | Query constraints ("show only what I may see")
     | ------------------------------------------------------------------ */

    /**
     * Narrow a query to the rows the user may reach for this permission.
     *   Rbac::constrain(Invoice::query(), 'billing.invoice.show')->paginate();
     *
     * @template TModel of Model
     *
     * @param  Builder<TModel>  $query
     * @return Builder<TModel>
     */
    public function constrain(Builder $query, string $permission, ?Model $user = null): Builder
    {
        return $this->constraints->constrain($query, $permission, $user);
    }

    /* ------------------------------------------------------------------
     | Management: roles, role grants, assignments, direct overrides
     | ------------------------------------------------------------------ */

    public function role(string $slug, ?string $name = null, ?string $description = null, ?int $rank = null, ?string $guard = null): Role
    {
        return $this->roles->role($slug, $name, $description, $rank, $guard);
    }

    /**
     * The highest rank among the roles the user holds in their guard, or null when they hold none.
     */
    public function rankOf(Model $user): ?int
    {
        return $this->roles->rankOf($user);
    }

    /**
     * May this actor assign or remove the role? Only roles strictly below their own rank.
     * A string role is looked up in the actor's guard; pass a Role to check across guards.
     */
    public function canAssign(Model $actor, Role|string $role): bool
    {
        return $this->roles->canAssign($actor, $role);
    }

    /**
     * Add a grant to a role. Creates the role if it does not exist yet.
     */
    public function grant(Role|string $role, string $permission, ?string $guard = null): RoleGrant
    {
        return $this->grantManager->grant($role, $permission, $guard);
    }

    public function revoke(Role|string $role, string $permission, ?string $guard = null): int
    {
        return $this->grantManager->revoke($role, $permission, $guard);
    }

    /**
     * Give the user a role. When $by is given (the actor making the change), the
     * role must sit strictly below the actor's rank. Without $by nothing is checked,
     * which is how seeders and trusted commands run.
     */
    public function assign(Model $user, Role|string $role, ?Model $by = null, ?DateTimeInterface $expiresAt = null): void
    {
        $this->roles->assign($user, $role, $by, $expiresAt);
    }

    /**
     * Give one role to many users in a single transaction. Each user is checked
     * against $by's rank exactly as assign() does; if one is refused, nothing is
     * written. Ids that match no user are skipped, so compare the result with the
     * number of ids you passed.
     *
     * @param  list<int|string>  $userIds
     * @return int the number of users that received the role
     */
    public function assignMany(array $userIds, Role|string $role, ?Model $by = null, ?DateTimeInterface $expiresAt = null): int
    {
        return $this->roles->assignMany($userIds, $role, $by, $expiresAt);
    }

    public function unassign(Model $user, Role|string $role, ?Model $by = null): int
    {
        return $this->roles->unassign($user, $role, $by);
    }

    /**
     * Direct allow. Pass $expiresAt for a time-boxed grant; it stops applying once that moment passes.
     */
    public function allow(Model $user, string $permission, ?DateTimeInterface $expiresAt = null): UserGrant
    {
        return $this->grantManager->allow($user, $permission, $expiresAt);
    }

    /**
     * Direct deny. Pass $expiresAt to lift the deny automatically.
     */
    public function deny(Model $user, string $permission, ?DateTimeInterface $expiresAt = null): UserGrant
    {
        return $this->grantManager->deny($user, $permission, $expiresAt);
    }

    /**
     * Delete role assignments and direct grants whose expiry has passed. Returns the number removed.
     */
    public function pruneExpired(): int
    {
        return $this->roles->pruneExpired();
    }

    /**
     * Remove a direct allow or deny for this exact permission and scope.
     */
    public function withdraw(Model $user, string $permission): int
    {
        return $this->grantManager->withdraw($user, $permission);
    }

    /**
     * Make the database match config('rbac.roles'). Roles are written in one
     * transaction, after every grant has been validated. Only grants that changed
     * are written: unchanged rows keep their ids, and a duplicate entry is ignored.
     * Inheritance cycles and inherits entries naming undefined roles are refused
     * before anything is written.
     *
     * @param  array<string, list<string>>  $definitions
     * @return array{roles: int, grants: int, added: int, removed: int, pruned: int}
     */
    public function sync(array $definitions, bool $prune = false, ?string $guard = null): array
    {
        return $this->roles->sync($definitions, $prune, $guard);
    }

    /**
     * Role x permission grid for the matrix command. Each cell is the widest scope,
     * inherited grants included, or null.
     *
     * @return array{roles: list<string>, rows: array<string, array<string, ?string>>}
     */
    public function matrix(?string $guard = null): array
    {
        return $this->roles->matrix($guard);
    }

    /**
     * The user that console commands run as (see config('rbac.console')).
     */
    public function consoleActor(): ?Model
    {
        return $this->context->consoleActor();
    }

    /**
     * The user model a guard authenticates, read from its auth provider.
     * Defaults to the default guard; falls back to auth.providers.users.model.
     *
     * @return class-string<Model>
     */
    public function userModel(?string $guard = null): string
    {
        return $this->context->userModel($guard);
    }

    /**
     * Forget memoised grants. Called automatically by every write method.
     *
     * Inside a transaction the cache version is bumped only once it commits.
     * Bumping earlier would let another request load the old rows and cache
     * them under the new version. A rollback leaves the cache alone.
     */
    public function flush(): void
    {
        $this->grants->flush();
    }

    /**
     * May this actor change the grants of this role? Same rule as canAssign():
     * only roles strictly below the actor's own rank, so nobody edits their own
     * role or one above it.
     */
    public function canEditRole(Model $actor, Role $role): bool
    {
        return $this->canAssign($actor, $role);
    }

    /* ------------------------------------------------------------------
     | Impersonation (support mode, off unless rbac.impersonation.enabled)
     | ------------------------------------------------------------------ */

    /**
     * Sign in as $target on its guard, keeping $actor in the session. The actor
     * must outrank the target (and hold rbac.impersonation.permission for it when
     * set). Ends at $expiresAt, or after rbac.impersonation.max_minutes. Changes
     * made meanwhile are recorded with the actor as the actor.
     */
    public function impersonate(Model $actor, Model $target, ?DateTimeInterface $expiresAt = null): void
    {
        $this->impersonation->start($actor, $target, $expiresAt);
    }

    /**
     * End the impersonation and sign the actor back in. Returns the actor, or null when none was running.
     */
    public function stopImpersonating(): ?Model
    {
        return $this->impersonation->stop();
    }

    /**
     * The real actor while an impersonation runs, or null. An expired one is ended here.
     */
    public function impersonator(): ?Model
    {
        return $this->impersonation->impersonator();
    }

    public function isImpersonating(): bool
    {
        return $this->impersonator() !== null;
    }

    public function canImpersonate(Model $actor, Model $target): bool
    {
        return $this->impersonation->canImpersonate($actor, $target);
    }

    /**
     * The guard a user model authenticates with. Models that define rbacGuard() (the HasRbac trait does) choose their own.
     */
    public function guardOf(Model $user): string
    {
        return $this->context->guardOf($user);
    }

    /**
     * The user's role assignments as a relation, with expires_at on the pivot.
     * Works for any user model; HasRbac::roles() returns the same relation.
     *
     * @return MorphToMany<Role, Model>
     */
    public function rolesOf(Model $user): MorphToMany
    {
        return $this->roles->rolesOf($user);
    }
}
