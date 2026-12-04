<?php

declare(strict_types=1);

namespace HansDeBoeck\Eidtail\Pdf;

use HansDeBoeck\Eidtail\Signature\CmsResult;
use HansDeBoeck\Eidtail\VerificationException;

/** Een handtekening in een PDF, met de uitkomst van de controle. */
final class PdfSignature
{
    /**
     * @param array{int, int, int, int} $byteRange
     */
    public function __construct(
        /** Het /ByteRange van de handtekening: [0, lengte1, start2, lengte2]. */
        public readonly array $byteRange,
        /** /SubFilter, bv. "ETSI.CAdES.detached" of "adbe.pkcs7.detached". */
        public readonly ?string $subFilter,
        /** true als de handtekening het hele bestand dekt (op de handtekening zelf na). */
        public readonly bool $coversWholeFile,
        /** /M uit het handtekeningwoordenboek: wat de computer van de ondertekenaar zei, geen vertrouwd tijdstempel. */
        public readonly ?\DateTimeImmutable $time,
        public readonly ?string $name,
        public readonly ?string $reason,
        public readonly ?string $location,
        /** De gecontroleerde CMS-handtekening, of null als de controle mislukte. */
        public readonly ?CmsResult $result,
        /** Waarom de controle mislukte, of null. */
        public readonly ?VerificationException $error,
    ) {
    }

    public function valid(): bool
    {
        return $this->result !== null;
    }
}
