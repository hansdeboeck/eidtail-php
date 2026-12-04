<?php

declare(strict_types=1);

namespace HansDeBoeck\Eidtail\Authentication;

use HansDeBoeck\Eidtail\Crypto\Signatures;

/**
 * Een willekeurige uitdaging voor eidtail.authenticate().
 *
 * Bewaar de uitdaging aan de serverkant (bv. in de sessie) en gebruik ze
 * precies één keer: verwijder ze uit de sessie zodra je een antwoord
 * controleert, ook als die controle mislukt. Anders kan iemand die een
 * ondertekend antwoord onderschept het opnieuw gebruiken zolang de tijdmarge
 * loopt.
 */
final class Challenge
{
    /** Zelfde regel als in de app. */
    public const PATTERN = '/^[A-Za-z0-9._~+\/=-]{16,512}$/';

    /** 32 willekeurige bytes als base64url (43 tekens). */
    public static function generate(int $bytes = 32): string
    {
        if ($bytes < 16) {
            throw new \InvalidArgumentException('Een uitdaging heeft minstens 16 willekeurige bytes nodig');
        }
        return Signatures::base64UrlEncode(random_bytes($bytes));
    }

    public static function isValid(mixed $challenge): bool
    {
        return is_string($challenge) && preg_match(self::PATTERN, $challenge) === 1;
    }
}
