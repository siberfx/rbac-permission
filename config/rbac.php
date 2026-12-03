<?php

declare(strict_types=1);

use Siberfx\RbacPermission\Scopes\GlobalScope;
use Siberfx\RbacPermission\Scopes\OwnScope;
use Siberfx\RbacPermission\Scopes\TeamScope;
use Siberfx\RbacPermission\Scopes\TenantScope;

/*
|--------------------------------------------------------------------------
| RBAC Permission
|--------------------------------------------------------------------------
|
| A permission is written as   module.resource.verb@scope
|
|   billing.invoice.edit@team   edit invoices, for records in my team
|   billing.invoice.*@tenant    every invoice verb, across my tenant
|   billing.*                   every billing permission (trailing wildcard)
|   *@global                    everything (super admin)
|
| The part before "@" is WHAT you may do. The part after "@" is WHERE: how far
| the grant reaches. Scopes are ordered by "level"; a wider scope covers every
| record a narrower one does.
|
*/

return [

    /*
    |----------------------------------------------------------------------
    | Tables
    |----------------------------------------------------------------------
    | Change these before publishing the migration if they clash with yours.
    */
    'tables' => [
        'roles' => 'rbac_roles',
        'role_grants' => 'rbac_role_grants',
        'role_assignments' => 'rbac_role_assignments',
        'user_grants' => 'rbac_user_grants',
        'audit_logs' => 'rbac_audit_logs',
    ],

    /*
    |----------------------------------------------------------------------
    | Database connection
    |----------------------------------------------------------------------
    | Connection for every RBAC table. null uses the default connection. Set
    | it before running the migration; the tables are created on it.
    */
    'connection' => env('RBAC_DB_CONNECTION'),

    /*
    |----------------------------------------------------------------------
    | Default scope
    |----------------------------------------------------------------------
    | Used when a grant is written without "@scope". Least privilege by default.
    */
    'default_scope' => 'own',

    /*
    |----------------------------------------------------------------------
    | Verbs (the vocabulary of the "verb" segment)
    |----------------------------------------------------------------------
    | show    read a record or view        access  enter an area, page or module
    | create  make a new record            edit    change an existing record
    | delete  remove a record              run     execute an action, job, command or report
    | export  take data out                approve a pending change
    | Add your own (e.g. "publish", "impersonate") here.
    */
    'verbs' => ['show', 'access', 'create', 'edit', 'delete', 'run', 'export', 'approve'],

    /*
    |----------------------------------------------------------------------
    | Module catalog
    |----------------------------------------------------------------------
    | Every permission that exists in the application. Grants that match no
    | catalog entry are rejected, so typos never silently do nothing.
    */
    'modules' => [
        'billing' => [
            'label' => 'Billing',
            'resources' => [
                'invoice' => ['show', 'create', 'edit', 'delete', 'export', 'approve'],
                'refund' => ['show', 'create', 'approve'],
            ],
        ],
        'reports' => [
            'label' => 'Reports',
            'resources' => [
                'sales' => ['access', 'show', 'export'],
            ],
        ],
        'ops' => [
            'label' => 'Operations',
            'resources' => [
                'cache' => ['run'],
                'queue' => ['run'],
            ],
        ],
        'admin' => [
            'label' => 'Administration',
            'resources' => [
                'panel' => ['access'],
                'user' => ['show', 'create', 'edit', 'delete'],
                'role' => ['show', 'edit'],
            ],
        ],
    ],

    /*
    |----------------------------------------------------------------------
    | Permission groups
    |----------------------------------------------------------------------
    | Named sets of permission patterns (no scope), granted as
    | 'group:{name}@scope', e.g. 'group:reports-read@team'. Groups are expanded
    | when grants are read, so changing a group here changes every role and
    | user that holds it. Members must match the catalog.
    |
    |   'groups' => [
    |       'reports-read' => ['reports.sales.access', 'reports.sales.show'],
    |       'billing-all' => ['billing.*'],
    |   ],
    */
    'groups' => [],

    /*
    |----------------------------------------------------------------------
    | Scopes (the "where" ladder)
    |----------------------------------------------------------------------
    | resolver: class implementing Siberfx\RbacPermission\Scopes\ScopeContract
    | level:    higher = wider reach. Used for "widest grant" and the matrix.
    */
    'scopes' => [
        'own' => ['level' => 10, 'resolver' => OwnScope::class],
        'team' => ['level' => 20, 'resolver' => TeamScope::class],
        'tenant' => ['level' => 30, 'resolver' => TenantScope::class],
        'global' => ['level' => 40, 'resolver' => GlobalScope::class],
    ],

    /*
    |----------------------------------------------------------------------
    | Columns used by the scopes
    |----------------------------------------------------------------------
    | On a resource model: who owns it, which team and tenant it belongs to.
    | Override per model with the HasRbacScopes trait.
    */
    'columns' => [
        'owner' => 'user_id',
        'team' => 'team_id',
        'tenant' => 'tenant_id',
    ],

    /*
    |----------------------------------------------------------------------
    | User relations
    |----------------------------------------------------------------------
    | Relation on the user model that returns its teams (for the team scope).
    */
    'user' => [
        'teams_relation' => 'teams',
    ],

    /*
    |----------------------------------------------------------------------
    | Roles as code
    |----------------------------------------------------------------------
    | Define roles here and run `php artisan rbac:sync` to write them to the
    | database. Roles not listed here are left alone unless you pass --prune.
    */
    'roles' => [
        'super-admin' => ['*@global'],

        'admin' => [
            'billing.*@tenant',
            'reports.*@tenant',
            'admin.*@tenant',
        ],

        'manager' => [
            'billing.invoice.show@team',
            'billing.invoice.create@team',
            'billing.invoice.edit@team',
            'billing.invoice.approve@team',
            'reports.sales.access@team',
            'reports.sales.export@team',
        ],

        'staff' => [
            'billing.invoice.show@own',
            'billing.invoice.create@own',
            'billing.invoice.edit@own',
        ],
    ],

    /*
    |----------------------------------------------------------------------
    | Role inheritance
    |----------------------------------------------------------------------
    | A role gets every grant of the roles it inherits from, directly or
    | through others. Child => parents. Nothing changes for roles that do not
    | appear here. Inherited grants keep the expiry of the assignment that
    | brought them in. Cycles and undefined roles are rejected by rbac:sync.
    |
    |   'inherits' => ['manager' => ['staff']],
    */
    'inherits' => [],

    /*
    |----------------------------------------------------------------------
    | Time windows
    |----------------------------------------------------------------------
    | A grant may apply only during a daily time window, written after the
    | grant: 'billing.invoice.edit@team|09:00-18:00'. The start is included,
    | the end is not, and a window such as 22:00-06:00 runs overnight. Outside
    | its window a grant does nothing (an allow does not allow, a deny does not
    | deny). Works in config roles, Rbac::grant(), allow() and deny().
    |
    | Off by default. Run the add_time_windows_to_rbac_grants migration
    | (php artisan vendor:publish --tag=rbac-migrations && php artisan migrate)
    | before enabling it. timezone: null uses app.timezone.
    */
    'time_windows' => [
        'enabled' => false,
        'timezone' => null,
    ],

    /*
    |----------------------------------------------------------------------
    | Role ranks (hierarchy)
    |----------------------------------------------------------------------
    | A higher rank outranks a lower one. An actor may only assign or remove a
    | role whose rank is strictly below the highest rank they hold, so an admin
    | can hand out "manager" but never "admin". Roles not listed keep rank 0.
    | Pass the actor as the third argument of Rbac::assign() / unassign().
    */
    'ranks' => [
        'super-admin' => 100,
        'admin' => 80,
        'manager' => 50,
        'staff' => 10,
    ],

    /*
    |----------------------------------------------------------------------
    | Guards
    |----------------------------------------------------------------------
    | The roles above belong to the default guard (auth.defaults.guard). For
    | another guard, add it here with its own roles and ranks. The same slug
    | may then exist under several guards with different grants.
    |
    | Each user model picks its guard with rbacGuard() (HasRbac defaults to the
    | default guard). Guard names must exist in config/auth.php.
    |
    |   'admin' => [
    |       'roles' => ['manager' => ['billing.*@tenant']],
    |       'ranks' => ['manager' => 50],
    |   ],
    */
    'guards' => [],

    /*
    |----------------------------------------------------------------------
    | Admin screens
    |----------------------------------------------------------------------
    | A small Blade UI for roles, role grants and user role assignments.
    | Off by default. Each page checks a catalog permission:
    |   admin.role.show  to view roles       admin.role.edit  to change grants
    |   admin.user.show  to view a user      admin.user.edit  to assign roles
    | Changes never grant more than the actor holds (see Rbac::canGrant()).
    */
    'ui' => [
        'enabled' => false,
        'prefix' => 'rbac',
        'middleware' => ['web', 'auth'],
    ],

    /*
    |----------------------------------------------------------------------
    | Console
    |----------------------------------------------------------------------
    | Commands marked with #[RequiresPermission] run as this user. Set
    | RBAC_CONSOLE_USER_ID, or supply a resolver closure. Unattended runs
    | (cron, deploy hooks) are denied unless allow_unattended is true.
    */
    'console' => [
        'user_id' => env('RBAC_CONSOLE_USER_ID'),
        'guard' => null,          // guard whose user model user_id belongs to; null = default guard
        'resolver' => null,
        'allow_unattended' => false,
    ],

    /*
    |----------------------------------------------------------------------
    | Impersonation (support mode)
    |----------------------------------------------------------------------
    | Rbac::impersonate($actor, $target) signs the actor in as the target on
    | the target's (session) guard, until Rbac::stopImpersonating() or until
    | it expires. Only an actor who outranks the target may do it; set
    | permission (e.g. 'admin.user.edit') to also require that permission on
    | the target. While it runs, changes are recorded with the real actor.
    | max_minutes applies when no expiry is passed; null means no limit.
    | Enabling it adds a middleware to the "web" group that ends expired runs.
    */
    'impersonation' => [
        'enabled' => false,
        'permission' => null,
        'max_minutes' => 60,
    ],

    /*
    |----------------------------------------------------------------------
    | Grant cache
    |----------------------------------------------------------------------
    | ttl = 0 disables the cross-request cache (grants are still memoised per
    | request). Any change made through the Rbac API invalidates the cache.
    */
    'cache' => [
        'store' => null,
        'ttl' => 0,
    ],

    /*
    |----------------------------------------------------------------------
    | Audit log
    |----------------------------------------------------------------------
    | When enabled, every change to roles, assignments and direct grants is
    | written to the audit table (rbac.tables.audit_logs). Each row records the
    | action, the actor (the "by" user, or the authenticated user), the subject,
    | and the permission, scope, effect and expiry involved.
    | Every change also fires Siberfx\RbacPermission\Events\RbacChanged, so you
    | can listen for it even without the table.
    */
    'audit' => [
        'enabled' => false,
    ],

    /*
    |----------------------------------------------------------------------
    | Gate integration
    |----------------------------------------------------------------------
    | When true, every catalog permission works with $user->can(...), @can
    | and Gate::allows(...). Names that are not in the catalog are untouched.
    */
    'register_gate' => true,

    /*
    | When true, RBAC has the final say on catalog permissions: if no grant
    | covers the subject, the Gate denies instead of falling through to your
    | own Gate::define() callbacks and policies. When false (the default), a
    | gate or policy may still allow a catalog permission RBAC does not grant.
    | Explicit denies always win, whatever this is set to.
    */
    'gate_authoritative' => false,

    /*
    |----------------------------------------------------------------------
    | Client IP restriction (the "rbac" route middleware)
    |----------------------------------------------------------------------
    | Addresses or CIDR ranges, IPv4 or IPv6. Both empty (the default) means no
    | IP check. A match in ip_deny is always refused; when ip_allow is not empty,
    | only matching addresses get through. Refused requests get HTTP 403.
    | The IP comes from $request->ip(): configure trusted proxies first when the
    | app runs behind a load balancer. This only covers routes using "rbac".
    |
    |   'ip_allow' => ['10.0.0.0/8', '192.168.1.20'],
    */
    'ip_allow' => [],

    'ip_deny' => [],

    /*
    |----------------------------------------------------------------------
    | Rate limit on denied requests (the "rbac" route middleware)
    |----------------------------------------------------------------------
    | When enabled, a user who is denied max_denials times within decay_seconds
    | (counted per user and client IP) gets HTTP 429 with Retry-After until the
    | window passes. Allowed requests are never counted. Uses the default cache.
    */
    'rate_limit' => [
        'enabled' => false,
        'max_denials' => 10,
        'decay_seconds' => 60,
    ],
];
