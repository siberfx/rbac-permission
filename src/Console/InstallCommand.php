<?php

declare(strict_types=1);

namespace Siberfx\RbacPermission\Console;

use Illuminate\Console\Command;

class InstallCommand extends Command
{
    protected $signature = 'install:rbac-permission
        {--force : Overwrite a config file that was already published}
        {--no-migrate : Publish the files but do not run the migration}';

    protected $description = 'Publish the RBAC config and migration, then run the migration';

    public function handle(): int
    {
        $steps = [
            ['vendor:publish', ['--tag' => 'rbac-config', '--force' => (bool) $this->option('force')]],
            ['vendor:publish', ['--tag' => 'rbac-migrations']],
        ];

        if (! $this->option('no-migrate')) {
            $steps[] = ['migrate', []];
        }

        foreach ($steps as [$command, $arguments]) {
            if ($this->call($command, $arguments) !== self::SUCCESS) {
                $this->error("Step [{$command}] failed.");

                return self::FAILURE;
            }
        }

        $this->info('RBAC is installed. Next: describe your permissions in config/rbac.php, then run php artisan rbac:sync.');

        return self::SUCCESS;
    }
}
