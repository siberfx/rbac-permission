<?php

declare(strict_types=1);

namespace Siberfx\RbacPermission\Support;

use DateTimeImmutable;
use DateTimeZone;

/**
 * One effective grant, loaded from a role or from a direct user override.
 * $expiresAt is kept so a cached grant still stops applying on time.
 * $activeFrom / $activeTo ("HH:MM") limit it to a daily time window (rbac.time_windows).
 */
final readonly class Grant
{
    public const ALLOW = 'allow';

    public const DENY = 'deny';

    public function __construct(
        public string $permission,
        public string $scope,
        public string $effect,
        public string $source,
        public ?int $expiresAt = null,
        public ?string $activeFrom = null,
        public ?string $activeTo = null,
    ) {}

    /**
     * True while the grant applies: it has no expiry, or the expiry (a Unix timestamp) is still ahead.
     */
    public function isActive(?int $now = null): bool
    {
        return $this->expiresAt === null || $this->expiresAt > ($now ?? time());
    }

    /**
     * True when the grant has no time window, or the moment falls inside it in the
     * given timezone. The start is included and the end is not; a window whose end
     * is before its start runs overnight (22:00-06:00).
     */
    public function inWindow(int $now, string $timezone): bool
    {
        if ($this->activeFrom === null || $this->activeTo === null) {
            return true;
        }

        $time = (new DateTimeImmutable('@'.$now))->setTimezone(new DateTimeZone($timezone))->format('H:i');

        return $this->activeFrom < $this->activeTo
            ? $time >= $this->activeFrom && $time < $this->activeTo
            : $time >= $this->activeFrom || $time < $this->activeTo;
    }

    /**
     * Human readable form, e.g. "billing.invoice.edit@team" or "deny billing.invoice.delete@own".
     */
    public function label(): string
    {
        $grant = "{$this->permission}@{$this->scope}";

        if ($this->activeFrom !== null && $this->activeTo !== null) {
            $grant .= "|{$this->activeFrom}-{$this->activeTo}";
        }

        return $this->effect === self::DENY ? "deny {$grant}" : $grant;
    }
}
