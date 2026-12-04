<?php

declare(strict_types=1);

namespace HansDeBoeck\Eidtail\Authentication;

/** Resultaat van een geslaagde aanmelding. */
final class Result
{
    public function __construct(
        /** Pseudoniem voor deze website (43 tekens, base64url). Gebruik dit om de gebruiker te herkennen. */
        public readonly string $pseudonym,
        /** Land uit het certificaat, bv. "BE". */
        public readonly string $country,
        /** Volledige naam uit het certificaat, zonder "(Authentication)". */
        public readonly ?string $name,
        public readonly ?string $givenName,
        public readonly ?string $surname,
        /** SHA-256 van het authenticatiecertificaat (hex). Verandert bij een nieuwe kaart. */
        public readonly string $certificateFingerprint,
        /** Tijdstip van de handtekening volgens de app. */
        public readonly \DateTimeImmutable $time,
        /** "good" als OCSP het certificaat goedkeurde, "unchecked" als er niet gecontroleerd werd. */
        public readonly string $revocation,
        /** Enkel ingevuld na Verifier::withNationalNumber(). */
        public readonly ?string $nationalNumber = null,
    ) {
    }

    /** @return array<string, string|null> */
    public function toArray(): array
    {
        $out = [
            'pseudonym' => $this->pseudonym,
            'country' => $this->country,
            'name' => $this->name,
            'givenName' => $this->givenName,
            'surname' => $this->surname,
            'certificateFingerprint' => $this->certificateFingerprint,
            'time' => $this->time->format('Y-m-d\TH:i:s\Z'),
            'revocation' => $this->revocation,
        ];
        if ($this->nationalNumber !== null) {
            $out['nationalNumber'] = $this->nationalNumber;
        }
        return $out;
    }
}
