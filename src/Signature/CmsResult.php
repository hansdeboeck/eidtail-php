<?php

declare(strict_types=1);

namespace HansDeBoeck\Eidtail\Signature;

use HansDeBoeck\Eidtail\Certificate\Certificate;

/** Resultaat van een geldige CMS-handtekening. */
final class CmsResult
{
    /**
     * @param list<Certificate> $chain [ondertekenaar, ..., root]
     */
    public function __construct(
        /** CN van de ondertekenaar, bv. "Alice Specimen (Signature)". */
        public readonly ?string $signerName,
        /** serialNumber uit het certificaat (bij de Belgische eID het rijksregisternummer). */
        public readonly ?string $signerSerialNumber,
        public readonly Certificate $signerCertificate,
        public readonly array $chain,
        /**
         * signingTime uit de ondertekende attributen, als die er is. Dit is wat
         * de computer van de ondertekenaar zei, geen vertrouwd tijdstempel.
         */
        public readonly ?\DateTimeImmutable $signingTime,
        /** bv. "sha256" */
        public readonly string $digestAlgorithm,
        /** true als het certificaat nonRepudiation heeft (het handtekeningcertificaat van de eID). */
        public readonly bool $nonRepudiation,
        /** "good" of "unchecked" */
        public readonly string $revocation,
    ) {
    }
}
