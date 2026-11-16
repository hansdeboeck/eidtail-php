<?php

declare(strict_types=1);

namespace Deboeck\Eidtail\Revocation;

use Deboeck\Eidtail\Certificate\Certificate;

/**
 * Controleert niets. Enkel voor tests en ontwikkeling: zonder
 * intrekkingscontrole blijft een gestolen of verloren kaart bruikbaar tot het
 * certificaat verloopt.
 */
final class NullChecker implements Checker
{
    public function check(Certificate $certificate, Certificate $issuer): string
    {
        return self::UNCHECKED;
    }
}
