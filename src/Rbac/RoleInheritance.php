<?php

declare(strict_types=1);

namespace Siberfx\RbacPermission\Rbac;

use InvalidArgumentException;

/**
 * Role inheritance read from config ('rbac.inherits' or 'rbac.guards.{guard}.inherits').
 *
 * @internal
 */
final class RoleInheritance
{
    public function __construct(private readonly Context $context) {}

    /**
     * The role itself, then every role it inherits from, direct or indirect, within
     * one guard. Throws on a cycle such as A -> B -> A.
     *
     * @return list<string>
     */
    public function lineage(string $guard, string $slug): array
    {
        $inherits = $this->map($guard);
        $lineage = [];
        $pending = [[$slug, [$slug]]];

        while ($pending !== []) {
            [$role, $path] = array_pop($pending);

            if (in_array($role, $lineage, true)) {
                continue;
            }

            $lineage[] = $role;

            foreach ($inherits[$role] ?? [] as $parent) {
                if (in_array($parent, $path, true)) {
                    throw new InvalidArgumentException('Role inheritance cycle: '.implode(' -> ', [...$path, $parent]).'.');
                }

                $pending[] = [$parent, [...$path, $parent]];
            }
        }

        return $lineage;
    }

    /**
     * Every role named in an inherits entry must be defined for the guard, and no
     * role may inherit from itself, directly or through others.
     *
     * @param  list<string>  $roles
     */
    public function assertValid(string $guard, array $roles): void
    {
        foreach ($this->map($guard) as $child => $parents) {
            foreach ([$child, ...$parents] as $slug) {
                if (! in_array($slug, $roles, true)) {
                    throw new InvalidArgumentException("Role [{$slug}] appears in inherits for guard [{$guard}] but is not defined in roles.");
                }
            }
        }

        foreach ($roles as $slug) {
            $this->lineage($guard, $slug);
        }
    }

    /**
     * @return array<string, list<string>> child role => the roles it inherits from
     */
    private function map(string $guard): array
    {
        $map = [];

        foreach ($this->context->guardSetting($guard, 'inherits') as $child => $parents) {
            $map[(string) $child] = array_map('strval', (array) $parents);
        }

        return $map;
    }
}
