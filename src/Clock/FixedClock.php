<?php

declare(strict_types=1);

namespace HansDeBoeck\Eidtail\Clock;

/** Altijd hetzelfde tijdstip; handig voor tests. */
final class FixedClock implements Clock
{
    private \DateTimeImmutable $now;

    public function __construct(\DateTimeInterface|string $now)
    {
        $this->now = is_string($now)
            ? new \DateTimeImmutable($now, new \DateTimeZone('UTC'))
            : \DateTimeImmutable::createFromInterface($now);
    }

    public function now(): \DateTimeImmutable
    {
        return $this->now;
    }
}
