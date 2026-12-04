<?php

declare(strict_types=1);

namespace Deboeck\Eidtail\TrustedList;

/** Haalt een vertrouwenslijst op. Te vervangen in tests of door je eigen HTTP-client. */
interface Fetcher
{
    /** @throws \RuntimeException als het ophalen mislukt */
    public function get(string $url): string;
}
