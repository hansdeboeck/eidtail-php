<?php

declare(strict_types=1);

namespace Deboeck\Eidtail\Crypto;

use Deboeck\Eidtail\Asn1\Asn1Exception;
use Deboeck\Eidtail\Asn1\Der;
use Deboeck\Eidtail\Certificate\Certificate;

/** Hulpfuncties rond handtekeningen (RSA PKCS#1 v1.5 en ECDSA). */
final class Signatures
{
    /** Hashnamen zoals de app ze gebruikt -> naam voor OpenSSL. */
    public const HASHES = [
        'SHA-1' => 'sha1',
        'SHA-256' => 'sha256',
        'SHA-384' => 'sha384',
        'SHA-512' => 'sha512',
    ];

    /** OID's van hashalgoritmen. */
    public const HASH_OIDS = [
        '1.3.14.3.2.26' => 'sha1',
        '2.16.840.1.101.3.4.2.1' => 'sha256',
        '2.16.840.1.101.3.4.2.2' => 'sha384',
        '2.16.840.1.101.3.4.2.3' => 'sha512',
    ];

    /** OID's van handtekeningalgoritmen -> [sleuteltype, hash]. Hash null: volgt uit de context (rsaEncryption). */
    public const SIGNATURE_OIDS = [
        '1.2.840.113549.1.1.1' => ['rsa', null],
        '1.2.840.113549.1.1.5' => ['rsa', 'sha1'],
        '1.2.840.113549.1.1.11' => ['rsa', 'sha256'],
        '1.2.840.113549.1.1.12' => ['rsa', 'sha384'],
        '1.2.840.113549.1.1.13' => ['rsa', 'sha512'],
        '1.2.840.10045.4.1' => ['ec', 'sha1'],
        '1.2.840.10045.4.3.2' => ['ec', 'sha256'],
        '1.2.840.10045.4.3.3' => ['ec', 'sha384'],
        '1.2.840.10045.4.3.4' => ['ec', 'sha512'],
    ];

    /** ECDSA r||s (zoals de kaart het geeft) naar DER (SEQUENCE van twee INTEGERs). */
    public static function ecdsaRawToDer(string $raw): string
    {
        $len = strlen($raw);
        if ($len === 0 || $len % 2 !== 0) {
            throw new \InvalidArgumentException('Een ECDSA-handtekening in r||s-formaat heeft een even aantal bytes');
        }
        $half = intdiv($len, 2);
        return Der::sequence(Der::integer(substr($raw, 0, $half)), Der::integer(substr($raw, $half)));
    }

    /** Lijkt dit op een DER-gecodeerde ECDSA-handtekening? */
    public static function isEcdsaDer(string $signature): bool
    {
        if ($signature === '' || $signature[0] !== "\x30") {
            return false;
        }
        try {
            $seq = Der::decode($signature);
            $c = $seq->children();
            return count($c) === 2 && $c[0]->tag === Der::INTEGER && $c[1]->tag === Der::INTEGER;
        } catch (Asn1Exception) {
            return false;
        }
    }

    /** openssl_verify zonder waarschuwingen; true enkel bij een geldige handtekening. */
    public static function verify(string $data, string $signature, \OpenSSLAsymmetricKey $key, string $hash): bool
    {
        $ok = @openssl_verify($data, $signature, $key, $hash);
        Certificate::clearOpenSslErrors();
        return $ok === 1;
    }

    /**
     * Probeer meerdere hashes, en bij EC zowel DER als r||s.
     *
     * @param list<string> $hashes OpenSSL-namen, bv. ['sha256', 'sha1']
     * @return string|null de hash die werkte, of null
     */
    public static function verifyAny(string $data, string $signature, Certificate $cert, array $hashes): ?string
    {
        $key = $cert->publicKey();
        $candidates = [$signature];
        if ($cert->keyType() === 'ec' && !self::isEcdsaDer($signature) && strlen($signature) % 2 === 0 && $signature !== '') {
            $candidates[] = self::ecdsaRawToDer($signature);
        }
        foreach ($hashes as $hash) {
            foreach ($candidates as $sig) {
                if (self::verify($data, $sig, $key, $hash)) {
                    return $hash;
                }
            }
        }
        return null;
    }

    /** Strikte base64 (ook base64url), of null. */
    public static function base64(mixed $value): ?string
    {
        if (!is_string($value) || $value === '') {
            return null;
        }
        $clean = strtr(preg_replace('/\s+/', '', $value) ?? '', '-_', '+/');
        $decoded = base64_decode($clean, true);
        return $decoded === false || $decoded === '' ? null : $decoded;
    }

    public static function base64UrlEncode(string $bytes): string
    {
        return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
    }
}
