<?php

declare(strict_types=1);

namespace HansDeBoeck\Eidtail\Certificate;

use HansDeBoeck\Eidtail\VerificationException;

/**
 * Controleert een keten van een eindcertificaat naar een vertrouwde root.
 *
 * - Elke schakel wordt met openssl_x509_verify gecontroleerd tegen de sleutel
 *   van de uitgever, en de namen (issuer/subject) moeten exact overeenkomen.
 * - Tussenliggende certificaten komen uit de meegestuurde lijst en moeten een
 *   CA zijn (basicConstraints) met keyCertSign als keyUsage aanwezig is.
 * - De keten moet eindigen bij een zelfondertekende root die op vingerafdruk
 *   in de TrustStore staat. Een zelfondertekend certificaat uit de
 *   meegestuurde lijst wordt nooit vertrouwd.
 * - Elk certificaat moet geldig zijn op het opgegeven tijdstip.
 */
final class ChainValidator
{
    public function __construct(
        private readonly TrustStore $trustStore,
        private readonly int $maxDepth = 5,
    ) {
    }

    /**
     * @param list<Certificate> $untrusted tussenliggende certificaten (volgorde maakt niet uit)
     * @return list<Certificate> de keten: [eindcertificaat, ..., root]
     */
    public function validate(Certificate $leaf, array $untrusted, \DateTimeInterface $at): array
    {
        if ($this->trustStore->contains($leaf)) {
            throw new VerificationException(VerificationException::CHAIN_UNTRUSTED, 'Het eindcertificaat is zelf een rootcertificaat');
        }
        $path = [$leaf];
        $current = $leaf;
        while (true) {
            $this->checkValidity($current, $at, count($path) === 1);
            if (count($path) > 1 && $this->trustStore->contains($current)) {
                return $path;
            }
            if (count($path) > $this->maxDepth) {
                throw new VerificationException(VerificationException::CHAIN_UNTRUSTED, 'De keten is te lang');
            }

            $next = null;
            foreach ($this->trustStore->candidatesFor($current) as $root) {
                if ($current->isIssuedBy($root)) {
                    $next = $root;
                    break;
                }
            }
            if ($next === null) {
                foreach ($untrusted as $candidate) {
                    if (in_array($candidate, $path, true) || $candidate->der === $current->der) {
                        continue;
                    }
                    if ($candidate->subjectDer !== $current->issuerDer || $candidate->isSelfSigned()) {
                        // Een zelfondertekend certificaat uit de keten van de client vertrouwen we nooit.
                        continue;
                    }
                    if ($current->isIssuedBy($candidate)) {
                        $next = $candidate;
                        break;
                    }
                }
                if ($next !== null) {
                    if (!$next->isCa()) {
                        throw new VerificationException(VerificationException::CHAIN_UNTRUSTED, sprintf('Het tussenliggende certificaat "%s" is geen CA', $this->label($next)));
                    }
                    if ($next->keyUsage() !== null && !$next->hasKeyUsage(Certificate::KU_KEY_CERT_SIGN)) {
                        throw new VerificationException(VerificationException::CHAIN_UNTRUSTED, sprintf('Het tussenliggende certificaat "%s" mag geen certificaten ondertekenen', $this->label($next)));
                    }
                }
            }
            if ($next === null) {
                throw new VerificationException(VerificationException::CHAIN_UNTRUSTED, sprintf(
                    'Geen vertrouwde uitgever gevonden voor "%s" (uitgegeven door "%s")',
                    $this->label($current),
                    $current->issuer()['CN'][0] ?? 'onbekend',
                ));
            }
            $path[] = $next;
            $current = $next;
        }
    }

    private function checkValidity(Certificate $cert, \DateTimeInterface $at, bool $isLeaf): void
    {
        $what = $isLeaf ? 'Het certificaat' : sprintf('Het certificaat "%s" in de keten', $this->label($cert));
        if ($at < $cert->notBefore) {
            throw new VerificationException(VerificationException::CERTIFICATE_NOT_YET_VALID, sprintf('%s is pas geldig vanaf %s', $what, $cert->notBefore->format('Y-m-d H:i:s \U\T\C')));
        }
        if ($at > $cert->notAfter) {
            throw new VerificationException(VerificationException::CERTIFICATE_EXPIRED, sprintf('%s is verlopen op %s', $what, $cert->notAfter->format('Y-m-d H:i:s \U\T\C')));
        }
    }

    private function label(Certificate $cert): string
    {
        return $cert->subjectValue('CN') ?? $cert->fingerprint();
    }
}
