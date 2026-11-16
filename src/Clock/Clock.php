<?php

declare(strict_types=1);

namespace Deboeck\Eidtail\Clock;

/** Geeft het huidige tijdstip, zodat je in tests een vaste tijd kan gebruiken. */
interface Clock
{
    public function now(): \DateTimeImmutable;
}
