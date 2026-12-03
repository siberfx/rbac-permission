<?php

declare(strict_types=1);

namespace Siberfx\RbacPermission\Scopes;

use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Query\Builder as QueryBuilder;

/**
 * A scope answers two questions for a grant:
 *  - covers():    may this user act on this one record?
 *  - constrain(): which rows of a query does this user reach? (lists, exports)
 *
 * constrain() must add at least one WHERE clause, unless the scope is global.
 *
 * Writing a scope safely:
 *  - Bind every value. Use where('col', $value), whereIn() and whereColumn();
 *    if you need whereRaw(), pass values as bindings (whereRaw('col = ?', [$v])),
 *    never interpolate user, request or model data into the SQL string.
 *  - Never take column or table names from input. Read them from config or from
 *    the model (see HasRbacScopes), and qualify them with $model->qualifyColumn().
 *  - Fail closed. When the user has nothing to match (no team, no tenant), add a
 *    clause that matches no row, such as whereRaw('1 = 0'); returning without a
 *    clause would let the grant reach every row.
 *  - Keep covers() and constrain() in agreement: a record covers() accepts must be
 *    a row constrain() keeps, and the other way round.
 *  - Group OR conditions in a closure (where(fn ($q) => ...)): constrain() runs
 *    inside a larger query, and a bare orWhere() would widen it.
 *  - Do not run queries or side effects that depend on untrusted input in covers();
 *    it runs on every check.
 */
interface ScopeContract
{
    public function covers(Model $user, Model $subject): bool;

    /**
     * @param  Builder<covariant Model>|QueryBuilder  $query
     */
    public function constrain($query, Model $user, Model $model): void;
}
