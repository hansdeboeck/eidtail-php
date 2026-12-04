<?php

declare(strict_types=1);

namespace HansDeBoeck\Eidtail\Pdf;

/** Alle handtekeningen in een PDF, in de volgorde van het bestand. */
final class PadesResult
{
    /**
     * @param list<PdfSignature> $signatures
     */
    public function __construct(
        public readonly array $signatures,
    ) {
    }

    /**
     * Elke handtekening is geldig en de laatste dekt het hele bestand: na de
     * laatste handtekening is er niets meer gewijzigd of toegevoegd.
     */
    public function valid(): bool
    {
        foreach ($this->signatures as $signature) {
            if (!$signature->valid()) {
                return false;
            }
        }
        return !$this->modifiedAfterSigning();
    }

    /** Er staat iets in het bestand na de laatste handtekening. */
    public function modifiedAfterSigning(): bool
    {
        $last = $this->signatures[array_key_last($this->signatures) ?? 0] ?? null;
        return $last === null || !$last->coversWholeFile;
    }
}
