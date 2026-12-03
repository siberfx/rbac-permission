<?php

declare(strict_types=1);

namespace Siberfx\RbacPermission\Rbac;

use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Model;
use Siberfx\RbacPermission\Scopes\ExcludesRows;
use Siberfx\RbacPermission\Support\Grant;

/**
 * Narrows an Eloquent query to the rows a user may reach for a permission.
 *
 * @internal
 */
final class ConstraintBuilder
{
    public function __construct(
        private readonly Context $context,
        private readonly GrantStore $grants,
    ) {}

    /**
     * @template TModel of Model
     *
     * @param  Builder<TModel>  $query
     * @return Builder<TModel>
     */
    public function constrain(Builder $query, string $permission, ?Model $user = null): Builder
    {
        $context = $this->context;
        $context->assertKnown($permission);

        $user ??= $context->currentUser();

        if ($user === null) {
            return $query->whereRaw('1 = 0');
        }

        $model = $query->getModel();
        $scopes = $context->scopes;
        $grants = array_values(array_filter(
            $this->grants->matching($user, $permission),
            fn (Grant $grant) => $scopes->has($grant->scope),
        ));

        foreach ($grants as $grant) {
            if ($grant->effect === Grant::DENY && $context->isUnrestricted($grant->scope)) {
                return $query->whereRaw('1 = 0');
            }
        }

        // The SQL of a grant depends only on its scope, so one clause per scope is
        // enough however many grants match: the WHERE stays as small as the scope list.
        $grants = $this->onePerScope($grants);

        $allows = array_values(array_filter($grants, fn (Grant $grant) => $grant->effect === Grant::ALLOW));

        if ($allows === []) {
            return $query->whereRaw('1 = 0');
        }

        $hasGlobal = array_any($allows, fn (Grant $grant) => $context->isUnrestricted($grant->scope));

        if (! $hasGlobal) {
            $query->where(function ($q) use ($allows, $user, $model, $scopes) {
                foreach ($allows as $grant) {
                    $q->orWhere(fn ($inner) => $scopes->get($grant->scope)->constrain($inner, $user, $model));
                }
            });
        }

        foreach ($grants as $grant) {
            if ($grant->effect !== Grant::DENY) {
                continue;
            }

            $scope = $scopes->get($grant->scope);

            // A plain NOT (...) also drops rows whose scope column is NULL, which
            // covers() does not treat as denied. Scopes that know their columns
            // exclude rows null-safely.
            if ($scope instanceof ExcludesRows) {
                $query->where(fn ($q) => $scope->exclude($q, $user, $model));
            } else {
                $query->whereNot(fn ($q) => $scope->constrain($q, $user, $model));
            }
        }

        return $query;
    }

    /**
     * Keep the first grant of each effect and scope.
     *
     * @param  list<Grant>  $grants
     * @return list<Grant>
     */
    private function onePerScope(array $grants): array
    {
        $unique = [];

        foreach ($grants as $grant) {
            $unique["{$grant->effect}@{$grant->scope}"] ??= $grant;
        }

        return array_values($unique);
    }
}
