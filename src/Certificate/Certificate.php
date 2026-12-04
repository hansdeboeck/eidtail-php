<?php

declare(strict_types=1);

namespace HansDeBoeck\Eidtail\Certificate;

use HansDeBoeck\Eidtail\Asn1\Asn1Exception;
use HansDeBoeck\Eidtail\Asn1\Der;
use HansDeBoeck\Eidtail\Asn1\Node;
use HansDeBoeck\Eidtail\VerificationException;

/**
 * Een X.509-certificaat, met de velden die dit pakket nodig heeft.
 *
 * De structuur wordt met de eigen DER-parser gelezen (namen, serienummer,
 * extensies); handtekeningen controleert OpenSSL.
 */
final class Certificate
{
    private const OID_RSA_ENCRYPTION = '1.2.840.113549.1.1.1';
    private const OID_RSASSA_PSS = '1.2.840.113549.1.1.10';

    public const KU_DIGITAL_SIGNATURE = 0;
    public const KU_NON_REPUDIATION = 1;
    public const KU_KEY_ENCIPHERMENT = 2;
    public const KU_KEY_CERT_SIGN = 5;
    public const KU_CRL_SIGN = 6;

    private const NAME_OIDS = [
        '2.5.4.3' => 'CN',
        '2.5.4.4' => 'SN',
        '2.5.4.5' => 'serialNumber',
        '2.5.4.6' => 'C',
        '2.5.4.7' => 'L',
        '2.5.4.8' => 'ST',
        '2.5.4.10' => 'O',
        '2.5.4.11' => 'OU',
        '2.5.4.42' => 'GN',
        '2.5.4.43' => 'initials',
    ];

    public readonly string $der;
    public readonly string $tbsDer;
    public readonly string $serial;
    public readonly string $issuerDer;
    public readonly string $subjectDer;
    public readonly string $subjectPublicKeyInfoDer;
    /** Inhoud van de subjectPublicKey BIT STRING (voor de OCSP issuerKeyHash). */
    public readonly string $subjectPublicKey;
    public readonly \DateTimeImmutable $notBefore;
    public readonly \DateTimeImmutable $notAfter;

    /** @var array<string, array{critical: bool, value: string}> */
    private array $extensions = [];
    /** @var array<string, list<string>> */
    private array $subject;
    /** @var array<string, list<string>> */
    private array $issuer;
    private ?\OpenSSLCertificate $x509 = null;
    private ?\OpenSSLAsymmetricKey $publicKey = null;
    private ?bool $selfSigned = null;

    private function __construct(string $der)
    {
        try {
            $cert = Der::decode($der)->expectTag(Der::SEQUENCE, 'certificaat');
            $tbs = $cert->child(0)->expectTag(Der::SEQUENCE, 'tbsCertificate');
            $parts = $tbs->children();
            $i = 0;
            if ($parts[0]->isContext(0)) {
                $i++;
            }
            $this->serial = $parts[$i]->asIntegerBytes();
            $issuer = $parts[$i + 2]->expectTag(Der::SEQUENCE, 'issuer');
            $validity = $parts[$i + 3]->expectTag(Der::SEQUENCE, 'validity');
            $subject = $parts[$i + 4]->expectTag(Der::SEQUENCE, 'subject');
            $spki = $parts[$i + 5]->expectTag(Der::SEQUENCE, 'subjectPublicKeyInfo');
            foreach (array_slice($parts, $i + 6) as $part) {
                if ($part->isContext(3)) {
                    foreach ($part->inner()->children() as $ext) {
                        $e = $ext->children();
                        $critical = count($e) === 3 && $e[1]->tag === Der::BOOLEAN && $e[1]->value !== "\x00";
                        $value = $e[count($e) - 1]->expectTag(Der::OCTET_STRING, 'extnValue')->value;
                        $this->extensions[$e[0]->asOid()] = ['critical' => $critical, 'value' => $value];
                    }
                }
            }
            $this->der = $der;
            $this->tbsDer = $tbs->raw;
            $this->issuerDer = $issuer->raw;
            $this->subjectDer = $subject->raw;
            $this->subjectPublicKeyInfoDer = $spki->raw;
            $this->subjectPublicKey = $spki->child(1)->asBitStringBytes();
            $this->notBefore = $validity->child(0)->asTime();
            $this->notAfter = $validity->child(1)->asTime();
            $this->subject = self::parseName($subject);
            $this->issuer = self::parseName($issuer);
        } catch (Asn1Exception $e) {
            throw new VerificationException(VerificationException::MALFORMED, 'Het certificaat kon niet gelezen worden: ' . $e->getMessage(), $e);
        }
    }

    /** Uit PEM, base64 van DER of ruwe DER. */
    public static function load(string $input): self
    {
        if ($input !== '' && $input[0] === "\x30") {
            return new self($input);
        }
        $input = trim($input);
        if (str_contains($input, '-----BEGIN')) {
            if (!preg_match('/-----BEGIN (?:X509 |TRUSTED )?CERTIFICATE-----(.+?)-----END (?:X509 |TRUSTED )?CERTIFICATE-----/s', $input, $m)) {
                throw new VerificationException(VerificationException::MALFORMED, 'Geen certificaat gevonden in de PEM-tekst');
            }
            $der = base64_decode(preg_replace('/\s+/', '', $m[1]) ?? '', true);
        } else {
            $der = base64_decode(preg_replace('/\s+/', '', $input) ?? '', true);
        }
        if (!is_string($der) || $der === '') {
            throw new VerificationException(VerificationException::MALFORMED, 'Het certificaat is geen geldige PEM, base64 of DER');
        }
        return new self($der);
    }

    /**
     * Alle certificaten uit een PEM-bestand met één of meer certificaten.
     *
     * @return list<self>
     */
    public static function loadAllPem(string $pem): array
    {
        preg_match_all('/-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----/s', $pem, $m);
        return array_map(static fn (string $p) => self::load($p), $m[0]);
    }

    public function toPem(): string
    {
        return "-----BEGIN CERTIFICATE-----\n" . chunk_split(base64_encode($this->der), 64, "\n") . "-----END CERTIFICATE-----\n";
    }

    /** SHA-256 van de DER, als kleine hexadecimale letters. */
    public function fingerprint(string $algorithm = 'sha256'): string
    {
        return hash($algorithm, $this->der);
    }

    public function serialHex(): string
    {
        return strtoupper(bin2hex($this->serial));
    }

    public function x509(): \OpenSSLCertificate
    {
        if ($this->x509 === null) {
            $x = openssl_x509_read($this->toPem());
            if ($x === false) {
                self::clearOpenSslErrors();
                throw new VerificationException(VerificationException::MALFORMED, 'OpenSSL kan het certificaat niet lezen');
            }
            $this->x509 = $x;
        }
        return $this->x509;
    }

    public function publicKey(): \OpenSSLAsymmetricKey
    {
        if ($this->publicKey === null) {
            $key = openssl_pkey_get_public($this->x509());
            if ($key === false) {
                self::clearOpenSslErrors();
                throw new VerificationException(VerificationException::UNSUPPORTED, 'De publieke sleutel van het certificaat wordt niet ondersteund');
            }
            $this->publicKey = $key;
        }
        return $this->publicKey;
    }

    /** 'rsa', 'ec' of 'rsa-pss' (een RSA-sleutel die enkel voor RSASSA-PSS mag dienen). */
    public function keyType(): string
    {
        $details = openssl_pkey_get_details($this->publicKey());
        return match ($details['type'] ?? null) {
            OPENSSL_KEYTYPE_RSA => 'rsa',
            OPENSSL_KEYTYPE_EC => 'ec',
            default => $this->spkiAlgorithm() === self::OID_RSASSA_PSS
                ? 'rsa-pss'
                : throw new VerificationException(VerificationException::UNSUPPORTED, 'Enkel RSA- en EC-sleutels worden ondersteund'),
        };
    }

    /**
     * De RSA-sleutel voor een ruwe RSA-bewerking. Bij een RSASSA-PSS-sleutel
     * (die OpenSSL in PHP niet als RSA herkent) dezelfde modulus en exponent
     * onder rsaEncryption.
     */
    public function rsaPublicKey(): \OpenSSLAsymmetricKey
    {
        $type = $this->keyType();
        if ($type === 'rsa') {
            return $this->publicKey();
        }
        if ($type !== 'rsa-pss') {
            throw new VerificationException(VerificationException::UNSUPPORTED, 'Dit is geen RSA-sleutel');
        }
        $spki = Der::sequence(Der::sequence(Der::oid(self::OID_RSA_ENCRYPTION), Der::null()), Der::decode($this->subjectPublicKeyInfoDer)->child(1)->raw);
        $key = openssl_pkey_get_public("-----BEGIN PUBLIC KEY-----\n" . chunk_split(base64_encode($spki), 64, "\n") . "-----END PUBLIC KEY-----\n");
        if ($key === false) {
            self::clearOpenSslErrors();
            throw new VerificationException(VerificationException::UNSUPPORTED, 'De RSASSA-PSS-sleutel kon niet gelezen worden');
        }
        return $key;
    }

    private function spkiAlgorithm(): string
    {
        return Der::decode($this->subjectPublicKeyInfoDer)->child(0)->child(0)->asOid();
    }

    public function keyBits(): int
    {
        $details = openssl_pkey_get_details($this->publicKey());
        return (int) ($details['bits'] ?? 0);
    }

    /** Is dit certificaat ondertekend door de sleutel van $issuer, met overeenkomende namen? */
    public function isIssuedBy(self $issuer): bool
    {
        if ($this->issuerDer !== $issuer->subjectDer) {
            return false;
        }
        $ok = openssl_x509_verify($this->x509(), $issuer->publicKey());
        self::clearOpenSslErrors();
        return $ok === 1;
    }

    public function isSelfSigned(): bool
    {
        return $this->selfSigned ??= $this->isIssuedBy($this);
    }

    public function isValidAt(\DateTimeInterface $at): bool
    {
        return $at >= $this->notBefore && $at <= $this->notAfter;
    }

    /** @return array<string, list<string>> bv. ['CN' => ['Alice Specimen (Authentication)'], 'C' => ['BE']] */
    public function subject(): array
    {
        return $this->subject;
    }

    /** @return array<string, list<string>> */
    public function issuer(): array
    {
        return $this->issuer;
    }

    public function subjectValue(string $key): ?string
    {
        return $this->subject[$key][0] ?? null;
    }

    public function hasExtension(string $oid): bool
    {
        return isset($this->extensions[$oid]);
    }

    public function extensionValue(string $oid): ?string
    {
        return $this->extensions[$oid]['value'] ?? null;
    }

    /**
     * Bits die in keyUsage aanstaan, of null als de extensie ontbreekt.
     *
     * @return list<int>|null
     */
    public function keyUsage(): ?array
    {
        $value = $this->extensionValue('2.5.29.15');
        if ($value === null) {
            return null;
        }
        try {
            $bits = Der::decode($value)->asBitStringBytes();
        } catch (Asn1Exception $e) {
            throw new VerificationException(VerificationException::MALFORMED, 'Ongeldige keyUsage-extensie', $e);
        }
        $out = [];
        for ($i = 0; $i < strlen($bits) * 8; $i++) {
            if (ord($bits[intdiv($i, 8)]) & (0x80 >> ($i % 8))) {
                $out[] = $i;
            }
        }
        return $out;
    }

    public function hasKeyUsage(int $bit): bool
    {
        return in_array($bit, $this->keyUsage() ?? [], true);
    }

    /** basicConstraints cA = TRUE. */
    public function isCa(): bool
    {
        $value = $this->extensionValue('2.5.29.19');
        if ($value === null) {
            return false;
        }
        try {
            $seq = Der::decode($value);
            $children = $seq->children();
            return isset($children[0]) && $children[0]->tag === Der::BOOLEAN && $children[0]->value !== "\x00";
        } catch (Asn1Exception $e) {
            throw new VerificationException(VerificationException::MALFORMED, 'Ongeldige basicConstraints-extensie', $e);
        }
    }

    /** @return list<string> OID's uit extendedKeyUsage */
    public function extendedKeyUsage(): array
    {
        $value = $this->extensionValue('2.5.29.37');
        if ($value === null) {
            return [];
        }
        try {
            return array_map(static fn (Node $n) => $n->asOid(), Der::decode($value)->children());
        } catch (Asn1Exception $e) {
            throw new VerificationException(VerificationException::MALFORMED, 'Ongeldige extendedKeyUsage-extensie', $e);
        }
    }

    /** @return list<string> OCSP-URL's uit authorityInfoAccess */
    public function ocspUrls(): array
    {
        $value = $this->extensionValue('1.3.6.1.5.5.7.1.1');
        if ($value === null) {
            return [];
        }
        $urls = [];
        try {
            foreach (Der::decode($value)->children() as $desc) {
                if ($desc->child(0)->asOid() === '1.3.6.1.5.5.7.48.1' && $desc->child(1)->tag === 0x86) {
                    $urls[] = $desc->child(1)->value;
                }
            }
        } catch (Asn1Exception $e) {
            throw new VerificationException(VerificationException::MALFORMED, 'Ongeldige authorityInfoAccess-extensie', $e);
        }
        return $urls;
    }

    /** @return array<string, list<string>> */
    private static function parseName(Node $name): array
    {
        $out = [];
        foreach ($name->children() as $rdn) {
            foreach ($rdn->children() as $atv) {
                $oid = $atv->child(0)->asOid();
                $key = self::NAME_OIDS[$oid] ?? $oid;
                try {
                    $out[$key][] = $atv->child(1)->asString();
                } catch (Asn1Exception) {
                    $out[$key][] = $atv->child(1)->value;
                }
            }
        }
        return $out;
    }

    public static function clearOpenSslErrors(): void
    {
        while (openssl_error_string() !== false) {
            // OpenSSL bewaart fouten in een wachtrij; leeg die zodat latere meldingen kloppen.
        }
    }
}
