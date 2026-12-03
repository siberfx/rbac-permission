<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

/**
 * Daily time windows on role grants and direct grants (rbac.time_windows).
 *
 * Each column is checked first, so this runs safely a second time and on an app
 * that added the columns some other way. The columns are only read when
 * rbac.time_windows.enabled is true.
 */
return new class extends Migration
{
    /**
     * The tables go on rbac.connection, or the default connection.
     */
    public function getConnection(): ?string
    {
        return config('rbac.connection') ?? $this->connection;
    }

    public function up(): void
    {
        foreach ($this->tables() as $table) {
            if (! Schema::hasTable($table)) {
                continue;
            }

            foreach (['active_from', 'active_to'] as $column) {
                if (! Schema::hasColumn($table, $column)) {
                    Schema::table($table, function (Blueprint $blueprint) use ($column) {
                        // "HH:MM", in rbac.time_windows.timezone.
                        $blueprint->string($column, 5)->nullable();
                    });
                }
            }
        }
    }

    public function down(): void
    {
        foreach ($this->tables() as $table) {
            if (! Schema::hasTable($table)) {
                continue;
            }

            foreach (['active_from', 'active_to'] as $column) {
                if (Schema::hasColumn($table, $column)) {
                    Schema::table($table, function (Blueprint $blueprint) use ($column) {
                        $blueprint->dropColumn($column);
                    });
                }
            }
        }
    }

    /**
     * @return list<string>
     */
    private function tables(): array
    {
        return [
            (string) config('rbac.tables.role_grants'),
            (string) config('rbac.tables.user_grants'),
        ];
    }
};
