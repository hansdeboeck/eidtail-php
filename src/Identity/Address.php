<?php

declare(strict_types=1);

namespace HansDeBoeck\Eidtail\Identity;

final class Address
{
    public function __construct(
        public readonly ?string $streetAndNumber,
        public readonly ?string $zipCode,
        public readonly ?string $municipality,
    ) {
    }

    /** @return array<string, string|null> */
    public function toArray(): array
    {
        return get_object_vars($this);
    }
}
