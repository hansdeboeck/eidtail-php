<?php

declare(strict_types=1);

namespace HansDeBoeck\Eidtail\Identity;

use HansDeBoeck\Eidtail\Certificate\Certificate;
use HansDeBoeck\Eidtail\Certificate\ChainValidator;
use HansDeBoeck\Eidtail\Certificate\TrustStore;
use HansDeBoeck\Eidtail\Clock\Clock;
use HansDeBoeck\Eidtail\Clock\SystemClock;
use HansDeBoeck\Eidtail\Crypto\Signatures;
use HansDeBoeck\Eidtail\VerificationException;

/**
 * Controleert de ruwe kaartbestanden uit
 * eidtail.readCard({ fields: [..., 'raw'] }) en leest de velden daaruit.
 *
 *   1. het Rijksregistercertificaat (RRN) is rechtstreeks uitgegeven door een
 *      vertrouwde root en is nu geldig;
 *   2. de handtekening van het RRN over het identiteitsbestand;
 *   3. de handtekening over het adresbestand (zonder de afsluitende nullen)
 *      gevolgd door de identiteitshandtekening;
 *   4. als de foto meegestuurd werd: de hash ervan staat in het identiteitsbestand
 *      (geef dan het volledige resultaat van readCard() door, of zet de foto in raw.photo).
 *
 * De velden komen uit de gecontroleerde bestanden, nooit uit de JSON van de
 * browser: die kan de gebruiker aanpassen.
 */
final class Verifier
{
    private const HASHES = ['sha256', 'sha1', 'sha384', 'sha512'];

    private readonly TrustStore $trustStore;
    private readonly Clock $clock;

    public function __construct(?TrustStore $trustStore = null, ?Clock $clock = null)
    {
        $this->trustStore = $trustStore ?? TrustStore::belgium();
        $this->clock = $clock ?? new SystemClock();
    }

    /**
     * @param array<string, mixed> $raw het veld `raw` uit readCard(), of het volledige resultaat (dan wordt ook photo.base64 gecontroleerd)
     * @throws VerificationException
     */
    public function verify(array $raw): Identity
    {
        if (isset($raw['raw']) && is_array($raw['raw'])) {
            // Het volledige resultaat van readCard(): de foto staat dan in photo.base64.
            $photo = is_array($raw['photo'] ?? null) ? ($raw['photo']['base64'] ?? null) : null;
            $raw = $raw['raw'];
            if (is_string($photo) && !isset($raw['photo'])) {
                $raw['photo'] = $photo;
            }
        }
        $identity = $this->bytes($raw, 'identity');
        $identitySignature = $this->bytes($raw, 'identitySignature');
        $rrn = Certificate::load($this->bytes($raw, 'rrnCertificate'));

        $chain = (new ChainValidator($this->trustStore, 1))->validate($rrn, [], $this->clock->now());
        if (count($chain) !== 2 || $rrn->isCa()) {
            throw new VerificationException(VerificationException::CHAIN_UNTRUSTED, 'Het Rijksregistercertificaat moet rechtstreeks door een vertrouwde root uitgegeven zijn');
        }

        if (Signatures::verifyAny($identity, $identitySignature, $rrn, self::HASHES) === null) {
            throw new VerificationException(VerificationException::SIGNATURE_INVALID, 'De handtekening van het Rijksregister over het identiteitsbestand klopt niet');
        }

        $address = null;
        if (isset($raw['address']) && $raw['address'] !== null && $raw['address'] !== '') {
            $addressBytes = $this->bytes($raw, 'address');
            $addressSignature = $this->bytes($raw, 'addressSignature');
            $trimmed = rtrim($addressBytes, "\x00");
            if (Signatures::verifyAny($trimmed . $identitySignature, $addressSignature, $rrn, self::HASHES) === null) {
                throw new VerificationException(VerificationException::SIGNATURE_INVALID, 'De handtekening van het Rijksregister over het adresbestand klopt niet');
            }
            $a = Tlv::parse($addressBytes);
            $address = new Address(
                streetAndNumber: $this->text($a, 0x01),
                zipCode: $this->text($a, 0x02),
                municipality: $this->text($a, 0x03),
            );
        }

        $f = Tlv::parse($identity);

        $photoVerified = false;
        if (isset($raw['photo']) && $raw['photo'] !== null && $raw['photo'] !== '') {
            $photo = $this->bytes($raw, 'photo');
            $expected = $f[0x11] ?? null;
            $algo = match (strlen((string) $expected)) {
                20 => 'sha1',
                32 => 'sha256',
                48 => 'sha384',
                64 => 'sha512',
                default => null,
            };
            if ($expected === null || $algo === null) {
                throw new VerificationException(VerificationException::MALFORMED, 'Het identiteitsbestand bevat geen bruikbare hash van de foto');
            }
            if (!hash_equals($expected, hash($algo, $photo, true))) {
                throw new VerificationException(VerificationException::DIGEST_MISMATCH, 'De foto hoort niet bij dit identiteitsbestand');
            }
            $photoVerified = true;
        }

        $documentType = $this->text($f, 0x0f);
        $specialStatus = $this->text($f, 0x10);

        return new Identity(
            surname: $this->text($f, 0x07),
            firstNames: $this->text($f, 0x08),
            thirdNameInitial: $this->text($f, 0x09),
            dateOfBirth: Dates::parseBirthDate($this->text($f, 0x0c)),
            placeOfBirth: $this->text($f, 0x0b),
            gender: self::gender($this->text($f, 0x0d)),
            nationality: $this->text($f, 0x0a),
            nationalNumber: $this->text($f, 0x06),
            cardNumber: $this->text($f, 0x01),
            validityBegin: Dates::parseCardDate($this->text($f, 0x03)),
            validityEnd: Dates::parseCardDate($this->text($f, 0x04)),
            issuingMunicipality: $this->text($f, 0x05),
            documentType: $documentType !== null && ctype_digit($documentType) ? (int) $documentType : null,
            nobleCondition: $this->text($f, 0x0e),
            specialStatus: $specialStatus !== null && ctype_digit($specialStatus) ? (int) $specialStatus : null,
            address: $address,
            photoVerified: $photoVerified,
            rrnCertificateFingerprint: $rrn->fingerprint(),
        );
    }

    /** @param array<string, mixed> $raw */
    private function bytes(array $raw, string $key): string
    {
        $value = Signatures::base64($raw[$key] ?? null);
        if ($value === null) {
            throw new VerificationException(VerificationException::MALFORMED, sprintf('"%s" ontbreekt in de ruwe kaartgegevens of is geen geldige base64', $key));
        }
        return $value;
    }

    /** @param array<int, string> $fields */
    private function text(array $fields, int $tag): ?string
    {
        if (!isset($fields[$tag])) {
            return null;
        }
        $value = trim($fields[$tag]);
        if ($value === '') {
            return null;
        }
        if (!preg_match('//u', $value)) {
            // Oudere kaarten: Latin-1.
            $value = (string) preg_replace_callback('/[\x80-\xff]/', static fn (array $m) => chr(0xc0 | (ord($m[0]) >> 6)) . chr(0x80 | (ord($m[0]) & 0x3f)), $value);
        }
        return $value;
    }

    private static function gender(?string $raw): ?string
    {
        $g = strtoupper(trim((string) $raw));
        return match ($g) {
            'M' => 'M',
            'F', 'V', 'W' => 'F',
            '' => null,
            default => $g,
        };
    }
}
