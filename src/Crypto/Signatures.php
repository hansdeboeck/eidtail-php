<?php

declare(strict_types=1);

namespace HansDeBoeck\Eidtail\Crypto;

use HansDeBoeck\Eidtail\Asn1\Asn1Exception;
use HansDeBoeck\Eidtail\Asn1\Der;
use HansDeBoeck\Eidtail\Certificate\Certificate;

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
     * RSASSA-PSS met MGF1 over dezelfde hash (RFC 8017, 9.1.2). openssl_verify
     * kent geen PSS, dus de RSA-bewerking gebeurt zonder padding en de
     * controle van de codering hier. De lengte van het zout volgt uit de
     * codering zelf.
     */
    public static function verifyRsaPss(string $data, string $signature, \OpenSSLAsymmetricKey $key, string $hash): bool
    {
        $details = openssl_pkey_get_details($key);
        if (!is_array($details) || ($details['type'] ?? null) !== OPENSSL_KEYTYPE_RSA) {
            return false;
        }
        $modBits = (int) $details['bits'];
        $k = intdiv($modBits + 7, 8);
        if (strlen($signature) !== $k) {
            return false;
        }
        $decrypted = '';
        $ok = @openssl_public_decrypt($signature, $decrypted, $key, OPENSSL_NO_PADDING);
        Certificate::clearOpenSslErrors();
        if (!$ok) {
            return false;
        }
        $emBits = $modBits - 1;
        $emLen = intdiv($emBits + 7, 8);
        $em = substr(str_pad($decrypted, $k, "\0", STR_PAD_LEFT), $k - $emLen);
        $hLen = strlen(hash($hash, '', true));
        if ($emLen < $hLen + 2 || $em[$emLen - 1] !== "\xbc") {
            return false;
        }
        $maskedDb = substr($em, 0, $emLen - $hLen - 1);
        $h = substr($em, $emLen - $hLen - 1, $hLen);
        $unusedBits = 8 * $emLen - $emBits;
        $topMask = $unusedBits === 0 ? 0 : (0xff << (8 - $unusedBits)) & 0xff;
        if ((ord($maskedDb[0]) & $topMask) !== 0) {
            return false;
        }
        $mask = '';
        for ($counter = 0; strlen($mask) < strlen($maskedDb); $counter++) {
            $mask .= hash($hash, $h . pack('N', $counter), true);
        }
        $db = $maskedDb ^ substr($mask, 0, strlen($maskedDb));
        $db[0] = chr(ord($db[0]) & (0xff >> $unusedBits));
        $separator = strpos($db, "\x01");
        if ($separator === false || trim(substr($db, 0, $separator), "\0") !== '') {
            return false;
        }
        $salt = substr($db, $separator + 1);
        return hash_equals($h, hash($hash, str_repeat("\0", 8) . hash($hash, $data, true) . $salt, true));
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
