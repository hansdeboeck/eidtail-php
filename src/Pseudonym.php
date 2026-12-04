<?php

declare(strict_types=1);

namespace HansDeBoeck\Eidtail;

use HansDeBoeck\Eidtail\Crypto\Signatures;

/**
 * Pseudoniem per website, exact zoals de app het berekent (versie 1).
 *
 *   wachtwoord = "<LAND>:<nummer, enkel cijfers en letters, hoofdletters>"
 *   zout       = SHA-256("eidtail-pseudonym-v1:<host in kleine letters>")
 *   scrypt N = 32768, r = 8, p = 1, 32 bytes, base64url zonder "="
 *
 * Dit is een pseudoniem, geen anonimiteit: met genoeg rekenkracht is het
 * rijksregisternummer terug te vinden (zie de README in de root).
 */
final class Pseudonym
{
    public const VERSION = 1;
    public const ALGORITHM = 'scrypt-N32768-r8-p1';

    /** libsodium-parameters die overeenkomen met N = 2^15, r = 8, p = 1. */
    private const OPSLIMIT = 1048576;
    private const MEMLIMIT = 67108864;

    public static function derive(string $nationalNumber, string $country, string $origin): string
    {
        $host = Origin::httpsHost($origin);
        $number = strtoupper(preg_replace('/[^0-9A-Za-z]/', '', $nationalNumber) ?? '');
        if ($number === '') {
            throw new \InvalidArgumentException('Er is geen nationaal nummer om een pseudoniem van te maken');
        }
        $password = strtoupper($country) . ':' . $number;
        $salt = hash('sha256', 'eidtail-pseudonym-v' . self::VERSION . ':' . $host, true);
        $key = sodium_crypto_pwhash_scryptsalsa208sha256(32, $password, $salt, self::OPSLIMIT, self::MEMLIMIT);
        sodium_memzero($password);
        sodium_memzero($number);
        $value = Signatures::base64UrlEncode($key);
        sodium_memzero($key);
        return $value;
    }
}
