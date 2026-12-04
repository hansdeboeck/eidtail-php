<?php

declare(strict_types=1);

namespace HansDeBoeck\Eidtail\Signature;

use HansDeBoeck\Eidtail\Asn1\Asn1Exception;
use HansDeBoeck\Eidtail\Asn1\Der;
use HansDeBoeck\Eidtail\Asn1\Node;
use HansDeBoeck\Eidtail\Certificate\Certificate;
use HansDeBoeck\Eidtail\Certificate\ChainValidator;
use HansDeBoeck\Eidtail\Certificate\TrustStore;
use HansDeBoeck\Eidtail\Clock\Clock;
use HansDeBoeck\Eidtail\Clock\SystemClock;
use HansDeBoeck\Eidtail\Crypto\Signatures;
use HansDeBoeck\Eidtail\Revocation\Checker;
use HansDeBoeck\Eidtail\Revocation\OcspChecker;
use HansDeBoeck\Eidtail\VerificationException;

/**
 * Controleert een losgekoppelde (detached) CMS SignedData-handtekening, zoals
 * eidtail.sign({ format: 'cms' }) die teruggeeft, over de inhoud die je zelf
 * hebt.
 *
 *   1. messageDigest in de ondertekende attributen is de hash van de inhoud;
 *   2. contentType in de attributen komt overeen met de SignedData;
 *   3. de handtekening over de ondertekende attributen (DER als SET);
 *   4. signingCertificateV2, als aanwezig, verwijst naar het certificaat van de ondertekenaar;
 *   5. de keten naar een vertrouwde root en (standaard) OCSP.
 *
 * Enkel één ondertekenaar per handtekening wordt ondersteund.
 */
final class CmsVerifier
{
    private const OID_SIGNED_DATA = '1.2.840.113549.1.7.2';
    private const OID_CONTENT_TYPE = '1.2.840.113549.1.9.3';
    private const OID_MESSAGE_DIGEST = '1.2.840.113549.1.9.4';
    private const OID_SIGNING_TIME = '1.2.840.113549.1.9.5';
    private const OID_SIGNING_CERT_V2 = '1.2.840.113549.1.9.16.2.47';
    private const OID_SIGNING_CERT_V1 = '1.2.840.113549.1.9.16.2.12';
    private const OID_EC_PUBLIC_KEY = '1.2.840.10045.2.1';

    private TrustStore $trustStore;
    /** null: standaard OCSP via de URL uit het certificaat, met de klok van deze klasse. */
    private ?Checker $revocation;
    private Clock $clock;

    public function __construct(?TrustStore $trustStore = null, ?Checker $revocation = null, ?Clock $clock = null)
    {
        $this->trustStore = $trustStore ?? TrustStore::belgium();
        $this->clock = $clock ?? new SystemClock();
        $this->revocation = $revocation;
    }

    /**
     * @param string $cms de handtekening: DER, base64 of PEM
     * @param string $content de ondertekende inhoud (de bytes van het document)
     * @param \DateTimeInterface|null $at tijdstip voor de geldigheid van de keten; standaard nu
     * @throws VerificationException
     */
    public function verify(string $cms, string $content, ?\DateTimeInterface $at = null): CmsResult
    {
        try {
            return $this->doVerify($this->decodeInput($cms), $content, $at ?? $this->clock->now());
        } catch (Asn1Exception $e) {
            throw new VerificationException(VerificationException::MALFORMED, 'De CMS-handtekening kon niet gelezen worden: ' . $e->getMessage(), $e);
        }
    }

    private function doVerify(string $der, string $content, \DateTimeInterface $at): CmsResult
    {
        $contentInfo = Der::decode($der)->expectTag(Der::SEQUENCE, 'ContentInfo');
        if ($contentInfo->child(0)->asOid() !== self::OID_SIGNED_DATA) {
            throw new VerificationException(VerificationException::MALFORMED, 'Dit is geen CMS SignedData');
        }
        if (!$contentInfo->child(1)->isContext(0)) {
            throw new Asn1Exception('De inhoud van ContentInfo ontbreekt');
        }
        $signedData = $contentInfo->child(1)->inner()->expectTag(Der::SEQUENCE, 'SignedData');
        $parts = $signedData->children();
        $encap = $parts[2]->expectTag(Der::SEQUENCE, 'encapContentInfo');
        $eContentType = $encap->child(0)->asOid();
        if (count($encap->children()) > 1) {
            throw new VerificationException(VerificationException::UNSUPPORTED, 'De handtekening bevat zelf de inhoud; enkel losgekoppelde handtekeningen worden ondersteund');
        }

        $certificates = [];
        $signerInfos = null;
        foreach (array_slice($parts, 3) as $p) {
            if ($p->isContext(0)) {
                foreach ($p->children() as $c) {
                    if ($c->tag === Der::SEQUENCE) {
                        $certificates[] = Certificate::load($c->raw);
                    }
                }
            } elseif ($p->tag === Der::SET) {
                $signerInfos = $p->children();
            }
        }
        if ($signerInfos === null || count($signerInfos) === 0) {
            throw new VerificationException(VerificationException::MALFORMED, 'De handtekening bevat geen ondertekenaar');
        }
        if (count($signerInfos) > 1) {
            throw new VerificationException(VerificationException::UNSUPPORTED, 'Handtekeningen met meer dan één ondertekenaar worden niet ondersteund');
        }

        $si = $signerInfos[0]->children();
        $signer = $this->findSigner($si[1], $certificates);
        $digestOid = $si[2]->child(0)->asOid();
        $digest = Signatures::HASH_OIDS[$digestOid] ?? null;
        if ($digest === null || $digest === 'sha1') {
            throw new VerificationException(VerificationException::UNSUPPORTED, sprintf('Het hashalgoritme %s wordt niet ondersteund', $digestOid));
        }

        $i = 3;
        $signedAttrs = null;
        if ($si[$i]->isContext(0)) {
            $signedAttrs = $si[$i];
            $i++;
        }
        $sigAlgOid = $si[$i]->child(0)->asOid();
        $signature = $si[$i + 1]->expectTag(Der::OCTET_STRING, 'signature')->value;

        $signingTime = null;
        if ($signedAttrs !== null) {
            $attrs = [];
            foreach ($signedAttrs->children() as $attr) {
                $oid = $attr->child(0)->asOid();
                if (isset($attrs[$oid])) {
                    throw new VerificationException(VerificationException::MALFORMED, 'Een ondertekend attribuut komt twee keer voor');
                }
                $values = $attr->child(1)->expectTag(Der::SET, 'attribuutwaarden')->children();
                if (count($values) !== 1) {
                    throw new VerificationException(VerificationException::MALFORMED, 'Een ondertekend attribuut heeft niet precies één waarde');
                }
                $attrs[$oid] = $values[0];
            }
            if (!isset($attrs[self::OID_MESSAGE_DIGEST], $attrs[self::OID_CONTENT_TYPE])) {
                throw new VerificationException(VerificationException::MALFORMED, 'messageDigest of contentType ontbreekt in de ondertekende attributen');
            }
            if ($attrs[self::OID_CONTENT_TYPE]->asOid() !== $eContentType) {
                throw new VerificationException(VerificationException::MALFORMED, 'Het contentType-attribuut past niet bij de handtekening');
            }
            $messageDigest = $attrs[self::OID_MESSAGE_DIGEST]->expectTag(Der::OCTET_STRING, 'messageDigest')->value;
            if (!hash_equals($messageDigest, hash($digest, $content, true))) {
                throw new VerificationException(VerificationException::DIGEST_MISMATCH, 'De handtekening hoort niet bij deze inhoud (messageDigest verschilt)');
            }
            if (isset($attrs[self::OID_SIGNING_TIME])) {
                $signingTime = $attrs[self::OID_SIGNING_TIME]->asTime();
            }
            if (isset($attrs[self::OID_SIGNING_CERT_V2])) {
                $this->checkSigningCertificate($attrs[self::OID_SIGNING_CERT_V2], $signer, 'sha256');
            } elseif (isset($attrs[self::OID_SIGNING_CERT_V1])) {
                $this->checkSigningCertificate($attrs[self::OID_SIGNING_CERT_V1], $signer, 'sha1');
            }
            // De handtekening gaat over de attributen gecodeerd als SET (tag 0x31) in plaats van [0].
            $signedBytes = "\x31" . substr($signedAttrs->raw, 1);
        } else {
            $signedBytes = $content;
        }

        $alg = Signatures::SIGNATURE_OIDS[$sigAlgOid] ?? ($sigAlgOid === self::OID_EC_PUBLIC_KEY ? ['ec', null] : null);
        if ($alg === null) {
            throw new VerificationException(VerificationException::UNSUPPORTED, sprintf('Het handtekeningalgoritme %s wordt niet ondersteund', $sigAlgOid));
        }
        $sigHash = $alg[1] ?? $digest;
        if ($alg[0] !== $signer->keyType()) {
            throw new VerificationException(VerificationException::SIGNATURE_INVALID, 'Het handtekeningalgoritme past niet bij de sleutel van de ondertekenaar');
        }
        if ($alg[0] === 'ec' && !Signatures::isEcdsaDer($signature)) {
            $signature = Signatures::ecdsaRawToDer($signature);
        }
        if (!Signatures::verify($signedBytes, $signature, $signer->publicKey(), $sigHash)) {
            throw new VerificationException(VerificationException::SIGNATURE_INVALID, 'De handtekening over de ondertekende attributen klopt niet');
        }

        $chain = (new ChainValidator($this->trustStore))->validate($signer, $certificates, $at);
        $revocation = ($this->revocation ?? new OcspChecker(clock: $this->clock))->check($signer, $chain[1]);

        return new CmsResult(
            signerName: $signer->subjectValue('CN'),
            signerSerialNumber: $signer->subjectValue('serialNumber'),
            signerCertificate: $signer,
            chain: $chain,
            signingTime: $signingTime,
            digestAlgorithm: $digest,
            nonRepudiation: $signer->hasKeyUsage(Certificate::KU_NON_REPUDIATION),
            revocation: $revocation,
        );
    }

    /** @param list<Certificate> $certificates */
    private function findSigner(Node $sid, array $certificates): Certificate
    {
        foreach ($certificates as $cert) {
            if ($sid->tag === Der::SEQUENCE) {
                if ($sid->child(0)->raw === $cert->issuerDer && $sid->child(1)->asIntegerBytes() === $cert->serial) {
                    return $cert;
                }
            } elseif ($sid->tag === 0x80) {
                $ski = $cert->extensionValue('2.5.29.14');
                if ($ski !== null && Der::decode($ski)->value === $sid->value) {
                    return $cert;
                }
            }
        }
        throw new VerificationException(VerificationException::MALFORMED, 'Het certificaat van de ondertekenaar zit niet in de handtekening');
    }

    private function checkSigningCertificate(Node $value, Certificate $signer, string $defaultHash): void
    {
        // SigningCertificate(V2) ::= SEQUENCE { certs SEQUENCE OF ESSCertID(v2), ... }
        $first = $value->child(0)->child(0);
        $fields = $first->children();
        $hash = $defaultHash;
        $k = 0;
        if ($fields[0]->tag === Der::SEQUENCE) {
            $hash = Signatures::HASH_OIDS[$fields[0]->child(0)->asOid()] ?? throw new VerificationException(VerificationException::UNSUPPORTED, 'Onbekend hashalgoritme in signingCertificateV2');
            $k = 1;
        }
        $certHash = $fields[$k]->expectTag(Der::OCTET_STRING, 'certHash')->value;
        if (!hash_equals($certHash, hash($hash, $signer->der, true))) {
            throw new VerificationException(VerificationException::SIGNATURE_INVALID, 'signingCertificateV2 verwijst naar een ander certificaat dan dat van de ondertekenaar');
        }
    }

    private function decodeInput(string $cms): string
    {
        if ($cms !== '' && $cms[0] === "\x30") {
            return $cms;
        }
        $cms = trim($cms);
        if (str_contains($cms, '-----BEGIN')) {
            if (!preg_match('/-----BEGIN [A-Z0-9 ]+-----(.+?)-----END [A-Z0-9 ]+-----/s', $cms, $m)) {
                throw new VerificationException(VerificationException::MALFORMED, 'Ongeldige PEM-tekst');
            }
            $cms = $m[1];
        }
        $der = Signatures::base64($cms);
        if ($der === null) {
            throw new VerificationException(VerificationException::MALFORMED, 'De CMS-handtekening is geen geldige DER, base64 of PEM');
        }
        return $der;
    }
}
