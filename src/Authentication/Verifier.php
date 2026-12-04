<?php

declare(strict_types=1);

namespace HansDeBoeck\Eidtail\Authentication;

use HansDeBoeck\Eidtail\Certificate\Certificate;
use HansDeBoeck\Eidtail\Certificate\ChainValidator;
use HansDeBoeck\Eidtail\Certificate\TrustStore;
use HansDeBoeck\Eidtail\Clock\Clock;
use HansDeBoeck\Eidtail\Clock\SystemClock;
use HansDeBoeck\Eidtail\Crypto\Signatures;
use HansDeBoeck\Eidtail\Origin;
use HansDeBoeck\Eidtail\Pseudonym;
use HansDeBoeck\Eidtail\Revocation\Checker;
use HansDeBoeck\Eidtail\Revocation\OcspChecker;
use HansDeBoeck\Eidtail\VerificationException;

/**
 * Controleert het antwoord van eidtail.authenticate().
 *
 *   $result = (new Verifier())->verify($antwoord, 'https://login.voorbeeld.be', $uitdagingUitDeSessie);
 *   $result->pseudonym;
 *
 * Wat er gecontroleerd wordt:
 *   1. het bericht wordt hier opnieuw opgebouwd met de verwachte herkomst en
 *      uitdaging; enkel het tijdstip komt uit het antwoord, en dat moet binnen
 *      de tijdmarge liggen;
 *   2. de handtekening over dat bericht, met de sleutel uit het certificaat;
 *   3. het certificaat is een authenticatiecertificaat (keyUsage digitalSignature);
 *   4. de keten naar een vertrouwde root (standaard Belgium Root CA3/CA4),
 *      geldig op het tijdstip van de handtekening;
 *   5. de intrekkingsstatus via OCSP (standaard aan).
 *
 * Objecten van deze klasse zijn onveranderlijk: de with...()-methoden geven een kopie.
 */
final class Verifier
{
    private TrustStore $trustStore;
    /** null: standaard OCSP via de URL uit het certificaat, met de klok van deze klasse. */
    private ?Checker $revocation;
    private Clock $clock;
    private int $maxClockSkew = 300;
    private bool $includeNationalNumber = false;

    public function __construct(?TrustStore $trustStore = null, ?Checker $revocation = null, ?Clock $clock = null)
    {
        $this->trustStore = $trustStore ?? TrustStore::belgium();
        $this->clock = $clock ?? new SystemClock();
        $this->revocation = $revocation;
    }

    public function withTrustStore(TrustStore $trustStore): self
    {
        $clone = clone $this;
        $clone->trustStore = $trustStore;
        return $clone;
    }

    public function withRevocationChecker(Checker $checker): self
    {
        $clone = clone $this;
        $clone->revocation = $checker;
        return $clone;
    }

    public function withClock(Clock $clock): self
    {
        $clone = clone $this;
        $clone->clock = $clock;
        return $clone;
    }

    /** Toegelaten verschil (seconden, in beide richtingen) tussen het tijdstip in het antwoord en nu. Standaard 300. */
    public function withMaxClockSkew(int $seconds): self
    {
        if ($seconds < 0) {
            throw new \InvalidArgumentException('De tijdmarge kan niet negatief zijn');
        }
        $clone = clone $this;
        $clone->maxClockSkew = $seconds;
        return $clone;
    }

    /**
     * Neem het rijksregisternummer op in het resultaat. Doe dit enkel als je
     * het echt nodig hebt (en een rechtsgrond hebt om het te verwerken).
     */
    public function withNationalNumber(bool $include = true): self
    {
        $clone = clone $this;
        $clone->includeNationalNumber = $include;
        return $clone;
    }

    /**
     * @param array<string, mixed> $response het JSON-antwoord van eidtail.authenticate(), als array
     * @param string $expectedOrigin de herkomst van jouw website, bv. "https://login.voorbeeld.be"
     * @param string $expectedChallenge de uitdaging die je in de sessie bewaarde
     * @throws VerificationException
     */
    public function verify(array $response, string $expectedOrigin, string $expectedChallenge): Result
    {
        $origin = Origin::normalize($expectedOrigin);
        if (!Challenge::isValid($expectedChallenge)) {
            throw new \InvalidArgumentException('De verwachte uitdaging heeft een ongeldig formaat; maak er een met Challenge::generate()');
        }

        if (isset($response['version']) && $response['version'] !== 1) {
            throw new VerificationException(VerificationException::MALFORMED, 'Onbekende versie van het aanmeldantwoord');
        }
        if (isset($response['origin'])) {
            if (!is_string($response['origin'])) {
                throw new VerificationException(VerificationException::MALFORMED, 'De herkomst in het antwoord is geen tekst');
            }
            if ($response['origin'] !== $origin) {
                throw new VerificationException(VerificationException::ORIGIN_MISMATCH, sprintf('Het antwoord is bedoeld voor %s, niet voor %s', $response['origin'], $origin));
            }
        }
        if (isset($response['challenge']) && (!is_string($response['challenge']) || !hash_equals($expectedChallenge, $response['challenge']))) {
            throw new VerificationException(VerificationException::CHALLENGE_MISMATCH, 'De uitdaging in het antwoord is niet de uitdaging die de server gaf');
        }

        // Tijdstip.
        $timeText = $response['time'] ?? null;
        if (!is_string($timeText) || preg_match(Message::TIME_PATTERN, $timeText) !== 1) {
            throw new VerificationException(VerificationException::MALFORMED, 'Het tijdstip ontbreekt of heeft geen geldig formaat (bv. 2026-11-16T10:20:00Z)');
        }
        $time = \DateTimeImmutable::createFromFormat('Y-m-d\TH:i:s\Z', $timeText, new \DateTimeZone('UTC'));
        if ($time === false || $time->format('Y-m-d\TH:i:s\Z') !== $timeText) {
            throw new VerificationException(VerificationException::MALFORMED, 'Het tijdstip bestaat niet');
        }
        $now = $this->clock->now();
        if (abs($now->getTimestamp() - $time->getTimestamp()) > $this->maxClockSkew) {
            throw new VerificationException(VerificationException::EXPIRED_TIME, sprintf('Het tijdstip van de handtekening (%s) ligt meer dan %d seconden van nu', $timeText, $this->maxClockSkew));
        }

        // Certificaten.
        if (!is_string($response['certificate'] ?? null)) {
            throw new VerificationException(VerificationException::MALFORMED, 'Het certificaat ontbreekt in het antwoord');
        }
        $certificate = Certificate::load($response['certificate']);
        $untrusted = [];
        foreach (is_array($response['chain'] ?? null) ? $response['chain'] : [] as $pem) {
            if (!is_string($pem)) {
                throw new VerificationException(VerificationException::MALFORMED, 'De keten bevat iets anders dan certificaten');
            }
            $untrusted[] = Certificate::load($pem);
        }

        // Authenticatiecertificaat, niet het handtekeningcertificaat.
        if (!$certificate->hasKeyUsage(Certificate::KU_DIGITAL_SIGNATURE)) {
            throw new VerificationException(VerificationException::WRONG_KEY_USAGE, 'Dit is geen authenticatiecertificaat (keyUsage digitalSignature ontbreekt); gebruik niet het handtekeningcertificaat');
        }

        // Handtekening over het zelf opgebouwde bericht.
        $message = Message::build($origin, $expectedChallenge, $timeText);
        $this->verifySignature($response, $message, $certificate);

        // Keten en intrekking.
        $chain = (new ChainValidator($this->trustStore))->validate($certificate, $untrusted, $time);
        $revocation = ($this->revocation ?? new OcspChecker(clock: $this->clock))->check($certificate, $chain[1]);

        // Identiteit uit het certificaat.
        $country = strtoupper((string) $certificate->subjectValue('C'));
        if (preg_match('/^[A-Z]{2}$/', $country) !== 1) {
            throw new VerificationException(VerificationException::MALFORMED, 'Het certificaat vermeldt geen land');
        }
        $number = (string) $certificate->subjectValue('serialNumber');
        $number = preg_replace('/^PNO[A-Z]{2}-/i', '', $number) ?? '';
        if ($number === '') {
            throw new VerificationException(VerificationException::MALFORMED, 'Het certificaat vermeldt geen rijksregisternummer');
        }
        $pseudonym = Pseudonym::derive($number, $country, $origin);
        $nationalNumber = $this->includeNationalNumber ? $number : null;
        sodium_memzero($number);

        $cn = $certificate->subjectValue('CN');
        $name = $cn === null ? null : trim(preg_replace('/\s*\((Authentication|Signature)\)\s*$/i', '', $cn) ?? $cn);

        return new Result(
            pseudonym: $pseudonym,
            country: $country,
            name: $name,
            givenName: $certificate->subjectValue('GN'),
            surname: $certificate->subjectValue('SN'),
            certificateFingerprint: $certificate->fingerprint(),
            time: $time,
            revocation: $revocation,
            nationalNumber: $nationalNumber,
        );
    }

    /** @param array<string, mixed> $response */
    private function verifySignature(array $response, string $message, Certificate $certificate): void
    {
        $keyType = $certificate->keyType();
        if (isset($response['keyType']) && $response['keyType'] !== $keyType) {
            throw new VerificationException(VerificationException::MALFORMED, 'Het sleuteltype in het antwoord past niet bij het certificaat');
        }
        $hashName = $response['hashAlgorithm'] ?? ($keyType === 'ec' ? 'SHA-384' : 'SHA-256');
        if (!in_array($hashName, ['SHA-256', 'SHA-384', 'SHA-512'], true)) {
            throw new VerificationException(VerificationException::UNSUPPORTED, 'Het hashalgoritme wordt niet ondersteund');
        }
        $hash = Signatures::HASHES[$hashName];

        // De r||s-handtekening is de bron; signatureDer enkel als die ontbreekt.
        $signature = Signatures::base64($response['signature'] ?? null);
        if ($signature === null && $keyType === 'ec') {
            $signature = Signatures::base64($response['signatureDer'] ?? null);
        }
        if ($signature === null) {
            throw new VerificationException(VerificationException::MALFORMED, 'De handtekening ontbreekt of is geen geldige base64');
        }
        if ($keyType === 'ec' && !Signatures::isEcdsaDer($signature)) {
            $size = intdiv($certificate->keyBits() + 7, 8);
            if (strlen($signature) !== 2 * $size) {
                throw new VerificationException(VerificationException::SIGNATURE_INVALID, 'De ECDSA-handtekening heeft niet de juiste lengte');
            }
            $signature = Signatures::ecdsaRawToDer($signature);
        }
        if (!Signatures::verify($message, $signature, $certificate->publicKey(), $hash)) {
            throw new VerificationException(VerificationException::SIGNATURE_INVALID, 'De handtekening klopt niet voor deze herkomst, uitdaging en dit tijdstip');
        }
    }
}
