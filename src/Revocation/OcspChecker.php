<?php

declare(strict_types=1);

namespace HansDeBoeck\Eidtail\Revocation;

use HansDeBoeck\Eidtail\Asn1\Asn1Exception;
use HansDeBoeck\Eidtail\Asn1\Der;
use HansDeBoeck\Eidtail\Asn1\Node;
use HansDeBoeck\Eidtail\Certificate\Certificate;
use HansDeBoeck\Eidtail\Clock\Clock;
use HansDeBoeck\Eidtail\Clock\SystemClock;
use HansDeBoeck\Eidtail\Crypto\Signatures;
use HansDeBoeck\Eidtail\VerificationException;

/**
 * Intrekkingscontrole via OCSP (RFC 6960).
 *
 * Het verzoek wordt zelf in DER opgebouwd (CertID met SHA-1 over de naam en
 * de publieke sleutel van de uitgever, plus het serienummer, en een nonce) en
 * met HTTP POST verstuurd naar de OCSP-URL uit de authorityInfoAccess van het
 * certificaat, of naar de URL die je opgeeft.
 *
 * Het antwoord moet ondertekend zijn door de uitgever zelf, of door een
 * responder-certificaat dat de uitgever uitgaf voor OCSP-ondertekening
 * (extendedKeyUsage id-kp-OCSPSigning).
 */
final class OcspChecker implements Checker
{
    private const OID_OCSP_BASIC = '1.3.6.1.5.5.7.48.1.1';
    private const OID_OCSP_NONCE = '1.3.6.1.5.5.7.48.1.2';
    private const OID_OCSP_SIGNING = '1.3.6.1.5.5.7.3.9';
    private const OID_SHA1 = '1.3.14.3.2.26';

    private const RESPONSE_STATUS = [
        1 => 'malformedRequest',
        2 => 'internalError',
        3 => 'tryLater',
        5 => 'sigRequired',
        6 => 'unauthorized',
    ];

    private readonly Clock $clock;
    private readonly HttpClient $http;

    /**
     * @param string|null $url vaste OCSP-URL; standaard die uit het certificaat
     * @param bool $failOpen bij een netwerkfout of ongeldig antwoord "unchecked" teruggeven in plaats van een fout
     * @param int $maxClockSkew toegelaten verschil (seconden) voor thisUpdate en nextUpdate
     * @param int $maxAgeWithoutNextUpdate maximale ouderdom van thisUpdate als nextUpdate ontbreekt
     */
    public function __construct(
        private readonly ?string $url = null,
        ?HttpClient $http = null,
        ?Clock $clock = null,
        private readonly bool $failOpen = false,
        private readonly bool $useNonce = true,
        private readonly int $maxClockSkew = 300,
        private readonly int $maxAgeWithoutNextUpdate = 86400,
    ) {
        $this->http = $http ?? new HttpClient();
        $this->clock = $clock ?? new SystemClock();
    }

    public function check(Certificate $certificate, Certificate $issuer): string
    {
        try {
            return $this->doCheck($certificate, $issuer);
        } catch (VerificationException $e) {
            if ($this->failOpen && $e->getErrorCode() === VerificationException::REVOCATION_FAILED) {
                return self::UNCHECKED;
            }
            throw $e;
        }
    }

    /** Het OCSP-verzoek in DER (publiek voor tests en wie het zelf wil versturen). */
    public function buildRequest(Certificate $certificate, Certificate $issuer, ?string $nonce = null): string
    {
        $certId = Der::sequence(
            Der::sequence(Der::oid(self::OID_SHA1), Der::null()),
            Der::octetString(sha1($issuer->subjectDer, true)),
            Der::octetString(sha1($issuer->subjectPublicKey, true)),
            Der::integer($certificate->serial),
        );
        $tbs = Der::sequence(Der::sequence(Der::sequence($certId)));
        if ($nonce !== null) {
            $ext = Der::sequence(Der::oid(self::OID_OCSP_NONCE), Der::octetString(Der::octetString($nonce)));
            $tbs = Der::sequence(Der::sequence(Der::sequence($certId)), Der::explicit(2, Der::sequence($ext)));
        }
        return Der::sequence($tbs);
    }

    private function doCheck(Certificate $certificate, Certificate $issuer): string
    {
        $url = $this->url ?? ($certificate->ocspUrls()[0] ?? null);
        if ($url === null) {
            throw new VerificationException(VerificationException::REVOCATION_FAILED, 'Het certificaat vermeldt geen OCSP-responder; geef er een op in de OcspChecker');
        }
        $nonce = $this->useNonce ? random_bytes(16) : null;
        $request = $this->buildRequest($certificate, $issuer, $nonce);
        $response = $this->http->post($url, $request, 'application/ocsp-request', 'application/ocsp-response');
        try {
            return $this->parseResponse($response, $certificate, $issuer, $nonce);
        } catch (Asn1Exception $e) {
            throw new VerificationException(VerificationException::REVOCATION_FAILED, 'Het OCSP-antwoord kon niet gelezen worden: ' . $e->getMessage(), $e);
        }
    }

    private function parseResponse(string $der, Certificate $certificate, Certificate $issuer, ?string $nonce): string
    {
        $ocsp = Der::decode($der)->expectTag(Der::SEQUENCE, 'OCSPResponse');
        $status = $ocsp->child(0)->expectTag(Der::ENUMERATED, 'responseStatus')->asInt();
        if ($status !== 0) {
            throw new VerificationException(VerificationException::REVOCATION_FAILED, sprintf('De OCSP-responder weigerde het verzoek (%s)', self::RESPONSE_STATUS[$status] ?? (string) $status));
        }
        $bytes = $ocsp->child(1);
        if (!$bytes->isContext(0)) {
            throw new Asn1Exception('responseBytes ontbreekt');
        }
        $responseBytes = $bytes->inner();
        if ($responseBytes->child(0)->asOid() !== self::OID_OCSP_BASIC) {
            throw new VerificationException(VerificationException::REVOCATION_FAILED, 'Enkel BasicOCSPResponse wordt ondersteund');
        }
        $basic = Der::decode($responseBytes->child(1)->expectTag(Der::OCTET_STRING, 'response')->value);
        $tbs = $basic->child(0)->expectTag(Der::SEQUENCE, 'tbsResponseData');
        $sigAlg = $basic->child(1)->child(0)->asOid();
        $signature = $basic->child(2)->asBitStringBytes();
        $certs = [];
        foreach (array_slice($basic->children(), 3) as $extra) {
            if ($extra->isContext(0)) {
                foreach ($extra->inner()->children() as $c) {
                    $certs[] = Certificate::load($c->raw);
                }
            }
        }

        $parts = $tbs->children();
        $i = $parts[0]->isContext(0) ? 1 : 0;
        $responderId = $parts[$i];
        $responses = $parts[$i + 2]->expectTag(Der::SEQUENCE, 'responses');
        $responseExtensions = null;
        foreach (array_slice($parts, $i + 3) as $p) {
            if ($p->isContext(1)) {
                $responseExtensions = $p->inner();
            }
        }

        // 1. De handtekening van het antwoord.
        $signer = $this->findSigner($responderId, $certs, $issuer);
        $this->verifySignature($tbs->raw, $signature, $sigAlg, $signer);

        // 2. De nonce, als de responder er een teruggeeft.
        if ($nonce !== null && $responseExtensions !== null) {
            foreach ($responseExtensions->children() as $ext) {
                if ($ext->child(0)->asOid() === self::OID_OCSP_NONCE) {
                    $value = $ext->child(count($ext->children()) - 1)->value;
                    $inner = $value;
                    try {
                        $inner = Der::decode($value)->value;
                    } catch (Asn1Exception) {
                        // Sommige responders zetten de nonce zonder extra OCTET STRING.
                    }
                    if (!hash_equals($nonce, $inner) && !hash_equals($nonce, $value)) {
                        throw new VerificationException(VerificationException::REVOCATION_FAILED, 'De nonce in het OCSP-antwoord hoort niet bij dit verzoek');
                    }
                }
            }
        }

        // 3. Het antwoord voor dit certificaat.
        foreach ($responses->children() as $single) {
            $sc = $single->children();
            if (!$this->matchesCertId($sc[0], $certificate, $issuer)) {
                continue;
            }
            $statusNode = $sc[1];
            $thisUpdate = $sc[2]->asTime();
            $nextUpdate = null;
            foreach (array_slice($sc, 3) as $p) {
                if ($p->isContext(0)) {
                    $nextUpdate = $p->inner()->asTime();
                }
            }
            $this->checkFreshness($thisUpdate, $nextUpdate);

            if ($statusNode->tag === 0x80) {
                return self::GOOD;
            }
            if ($statusNode->tag === 0xa1) {
                $when = Der::decodeAll($statusNode->value)[0]->asTime();
                throw new VerificationException(VerificationException::REVOKED, sprintf('Het certificaat is ingetrokken op %s', $when->format('Y-m-d H:i:s \U\T\C')));
            }
            if ($statusNode->tag === 0x82) {
                throw new VerificationException(VerificationException::REVOCATION_UNKNOWN, 'De OCSP-responder kent dit certificaat niet');
            }
            throw new Asn1Exception('Onbekende certStatus');
        }
        throw new VerificationException(VerificationException::REVOCATION_FAILED, 'Het OCSP-antwoord bevat geen status voor dit certificaat');
    }

    /** @param list<Certificate> $certs */
    private function findSigner(Node $responderId, array $certs, Certificate $issuer): Certificate
    {
        $matches = function (Certificate $c) use ($responderId): bool {
            if ($responderId->isContext(1)) {
                return $responderId->inner()->raw === $c->subjectDer;
            }
            if ($responderId->isContext(2)) {
                return hash_equals($responderId->inner()->value, sha1($c->subjectPublicKey, true));
            }
            return false;
        };
        if ($matches($issuer)) {
            return $issuer;
        }
        $now = $this->clock->now();
        foreach ($certs as $c) {
            if (!$matches($c)) {
                continue;
            }
            if ($c->der === $issuer->der) {
                return $issuer;
            }
            if (!$c->isIssuedBy($issuer)) {
                throw new VerificationException(VerificationException::REVOCATION_FAILED, 'Het OCSP-respondercertificaat is niet uitgegeven door de uitgever van het certificaat');
            }
            if (!in_array(self::OID_OCSP_SIGNING, $c->extendedKeyUsage(), true)) {
                throw new VerificationException(VerificationException::REVOCATION_FAILED, 'Het OCSP-respondercertificaat mag geen OCSP-antwoorden ondertekenen');
            }
            if (!$c->isValidAt($now)) {
                throw new VerificationException(VerificationException::REVOCATION_FAILED, 'Het OCSP-respondercertificaat is niet geldig');
            }
            return $c;
        }
        throw new VerificationException(VerificationException::REVOCATION_FAILED, 'Het certificaat dat het OCSP-antwoord ondertekende, ontbreekt of is niet vertrouwd');
    }

    private function verifySignature(string $data, string $signature, string $sigAlgOid, Certificate $signer): void
    {
        $alg = Signatures::SIGNATURE_OIDS[$sigAlgOid] ?? null;
        if ($alg === null || $alg[1] === null) {
            throw new VerificationException(VerificationException::REVOCATION_FAILED, sprintf('Het handtekeningalgoritme %s van het OCSP-antwoord wordt niet ondersteund', $sigAlgOid));
        }
        if ($alg[0] !== $signer->keyType() || !Signatures::verify($data, $signature, $signer->publicKey(), $alg[1])) {
            throw new VerificationException(VerificationException::REVOCATION_FAILED, 'De handtekening van het OCSP-antwoord klopt niet');
        }
    }

    private function matchesCertId(Node $certId, Certificate $certificate, Certificate $issuer): bool
    {
        $c = $certId->children();
        $hash = Signatures::HASH_OIDS[$c[0]->child(0)->asOid()] ?? null;
        if ($hash === null) {
            return false;
        }
        return $c[3]->asIntegerBytes() === $certificate->serial
            && hash_equals(hash($hash, $issuer->subjectDer, true), $c[1]->value)
            && hash_equals(hash($hash, $issuer->subjectPublicKey, true), $c[2]->value);
    }

    private function checkFreshness(\DateTimeImmutable $thisUpdate, ?\DateTimeImmutable $nextUpdate): void
    {
        $now = $this->clock->now()->getTimestamp();
        if ($thisUpdate->getTimestamp() > $now + $this->maxClockSkew) {
            throw new VerificationException(VerificationException::REVOCATION_FAILED, 'Het OCSP-antwoord ligt in de toekomst (thisUpdate)');
        }
        if ($nextUpdate !== null) {
            if ($nextUpdate->getTimestamp() < $now - $this->maxClockSkew) {
                throw new VerificationException(VerificationException::REVOCATION_FAILED, 'Het OCSP-antwoord is verouderd (nextUpdate is voorbij)');
            }
        } elseif ($thisUpdate->getTimestamp() < $now - $this->maxAgeWithoutNextUpdate) {
            throw new VerificationException(VerificationException::REVOCATION_FAILED, 'Het OCSP-antwoord is te oud');
        }
    }
}
