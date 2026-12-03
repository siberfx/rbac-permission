<?php

declare(strict_types=1);

namespace Siberfx\RbacPermission\Rbac;

use DateTimeInterface;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Auth\StatefulGuard;
use Illuminate\Database\Eloquent\Model;
use LogicException;
use Siberfx\RbacPermission\Exceptions\ImpersonationDenied;

/**
 * Support mode: an actor signs in as another user for a while. The real actor is
 * kept in the session, so changes made meanwhile are recorded under their name.
 *
 * @internal
 */
final class Impersonation
{
    public const SESSION_KEY = 'rbac.impersonation';

    public function __construct(
        private readonly Context $context,
        private readonly RoleManager $roles,
        private readonly DecisionEngine $decisions,
    ) {}

    public function start(Model $actor, Model $target, ?DateTimeInterface $expiresAt = null): void
    {
        $this->assertAllowed($actor, $target);

        if ($this->context->impersonationState() !== null) {
            throw new LogicException('An impersonation is already running. Stop it first.');
        }

        $maxMinutes = config('rbac.impersonation.max_minutes', 60);
        $expires = $expiresAt?->getTimestamp()
            ?? ($maxMinutes === null ? null : now()->addMinutes((int) $maxMinutes)->getTimestamp());

        $targetGuard = $this->context->guardOf($target);

        session()->put(self::SESSION_KEY, [
            'actor_guard' => $this->context->guardOf($actor),
            'actor_id' => $actor->getKey(),
            'target_guard' => $targetGuard,
            'target_id' => $target->getKey(),
            'expires_at' => $expires,
        ]);

        $this->guard($targetGuard)->login($this->authenticatable($target));

        $this->context->record('impersonation.started', $target, [
            'expires_at' => $expires === null ? null : now()->setTimestamp($expires),
        ], $actor);
    }

    /**
     * End the impersonation and sign the actor back in. Returns the actor, or null when none was running.
     */
    public function stop(): ?Model
    {
        $state = $this->context->impersonationState();

        if ($state === null) {
            return null;
        }

        $actor = $this->context->impersonator(includeExpired: true);
        $target = $this->context->userModel($state['target_guard'])::query()->find($state['target_id']);

        session()->forget(self::SESSION_KEY);

        $targetGuard = $this->guard($state['target_guard']);

        if ($state['target_guard'] !== $state['actor_guard']) {
            $targetGuard->logout();
        }

        if ($actor !== null) {
            $this->guard($state['actor_guard'])->login($this->authenticatable($actor));
        } else {
            $targetGuard->logout();
        }

        $this->context->record('impersonation.stopped', $target, [], $actor);

        return $actor;
    }

    /**
     * The real actor while an impersonation runs. An expired impersonation is ended here.
     */
    public function impersonator(): ?Model
    {
        if ($this->context->impersonationState() === null) {
            return null;
        }

        $actor = $this->context->impersonator();

        if ($actor === null) {
            $this->stop();
        }

        return $actor;
    }

    /**
     * Impersonation must be enabled; the actor must outrank the target, and hold
     * rbac.impersonation.permission for the target when one is set.
     */
    public function canImpersonate(Model $actor, Model $target): bool
    {
        if (! config('rbac.impersonation.enabled', false) || $actor->is($target)) {
            return false;
        }

        $actorRank = $this->roles->rankOf($actor);

        if ($actorRank === null || $actorRank <= ($this->roles->rankOf($target) ?? -1)) {
            return false;
        }

        $permission = config('rbac.impersonation.permission');

        return ! is_string($permission) || $permission === ''
            || $this->decisions->decision($permission, $target, $actor)->allowed();
    }

    private function assertAllowed(Model $actor, Model $target): void
    {
        if (! config('rbac.impersonation.enabled', false)) {
            throw new ImpersonationDenied('Impersonation is disabled (rbac.impersonation.enabled).');
        }

        if (! $this->canImpersonate($actor, $target)) {
            throw new ImpersonationDenied('You may not impersonate this user.');
        }
    }

    private function authenticatable(Model $user): Authenticatable
    {
        if (! $user instanceof Authenticatable) {
            throw new LogicException($user::class.' does not implement Authenticatable, so it cannot be signed in.');
        }

        return $user;
    }

    private function guard(string $name): StatefulGuard
    {
        $guard = auth()->guard($name);

        if (! $guard instanceof StatefulGuard) {
            throw new LogicException("Guard [{$name}] keeps no session, so it cannot impersonate.");
        }

        return $guard;
    }
}
