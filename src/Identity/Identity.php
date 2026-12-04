<?php

declare(strict_types=1);

namespace HansDeBoeck\Eidtail\Identity;

/**
 * Gegevens uit de ruwe kaartbestanden, na controle van de handtekeningen van
 * het Rijksregister. Datums in ISO-formaat (JJJJ-MM-DD).
 */
final class Identity
{
    public function __construct(
        public readonly ?string $surname,
        public readonly ?string $firstNames,
        public readonly ?string $thirdNameInitial,
        /** ISO-datum, of enkel een jaar als de kaart geen volledige datum heeft. */
        public readonly ?string $dateOfBirth,
        public readonly ?string $placeOfBirth,
        /** "M" of "F" (de kaart gebruikt M, F, V of W). */
        public readonly ?string $gender,
        public readonly ?string $nationality,
        public readonly ?string $nationalNumber,
        public readonly ?string $cardNumber,
        public readonly ?string $validityBegin,
        public readonly ?string $validityEnd,
        public readonly ?string $issuingMunicipality,
        public readonly ?int $documentType,
        public readonly ?string $nobleCondition,
        public readonly ?int $specialStatus,
        /** null als er geen adres meegestuurd werd. */
        public readonly ?Address $address,
        /** true als ook de foto meegestuurd en tegen de hash in het identiteitsbestand gecontroleerd werd. */
        public readonly bool $photoVerified,
        /** SHA-256 van het Rijksregistercertificaat (hex). */
        public readonly string $rrnCertificateFingerprint,
    ) {
    }

    /** @return array<string, mixed> */
    public function toArray(): array
    {
        $out = get_object_vars($this);
        $out['address'] = $this->address?->toArray();
        return $out;
    }
}
