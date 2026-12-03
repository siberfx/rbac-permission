<?php

declare(strict_types=1);

namespace Siberfx\RbacPermission\Console;

use Illuminate\Console\Command;
use Illuminate\Support\Carbon;
use Siberfx\RbacPermission\Exceptions\RoleAssignmentDenied;
use Siberfx\RbacPermission\Rbac;

class AssignManyCommand extends Command
{
    protected $signature = 'rbac:assign-many
        {role : Role slug}
        {userIds* : User ids}
        {--expires= : When the role stops applying, e.g. "+30 days" or "2027-01-31"}';

    protected $description = 'Give one role to many users in a single transaction';

    public function handle(Rbac $rbac): int
    {
        $expires = $this->option('expires') ? Carbon::parse($this->option('expires')) : null;
        $ids = array_values(array_map('strval', (array) $this->argument('userIds')));

        try {
            // The configured console actor (if any) is held to the role hierarchy.
            $count = $rbac->assignMany($ids, $this->argument('role'), $rbac->consoleActor(), $expires);
        } catch (RoleAssignmentDenied $e) {
            $this->error($e->getMessage());

            return self::FAILURE;
        }

        $this->info("Assigned [{$this->argument('role')}] to {$count} of ".count($ids).' user(s).');

        if ($count < count($ids)) {
            $this->warn('Some ids matched no user and were skipped.');
        }

        return self::SUCCESS;
    }
}
