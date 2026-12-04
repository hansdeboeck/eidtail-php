<?php

declare(strict_types=1);

namespace HansDeBoeck\Eidtail\Asn1;

/**
 * Eén gedecodeerd DER-element: tag, inhoud en de ruwe bytes (kop + inhoud).
 *
 * Enkel tags van één byte (alles wat in X.509, CMS en OCSP voorkomt).
 */
final class Node
{
    /** @var list<Node>|null */
    private ?array $children = null;

    public function __construct(
        public readonly int $tag,
        public readonly string $value,
        public readonly string $raw,
    ) {
    }

    public function isConstructed(): bool
    {
        return ($this->tag & 0x20) !== 0;
    }

    /** Klasse context-specifiek (0x80) met nummer $n, eender of het constructed is. */
    public function isContext(int $n): bool
    {
        return ($this->tag & 0xc0) === 0x80 && ($this->tag & 0x1f) === $n;
    }

    /**
     * De elementen binnen een constructed element.
     *
     * @return list<Node>
     */
    public function children(): array
    {
        if ($this->children === null) {
            if (!$this->isConstructed()) {
                throw new Asn1Exception(sprintf('Element met tag 0x%02x bevat geen onderliggende elementen', $this->tag));
            }
            $this->children = Der::decodeAll($this->value);
        }
        return $this->children;
    }

    public function child(int $index): Node
    {
        $children = $this->children();
        if (!isset($children[$index])) {
            throw new Asn1Exception(sprintf('Onderliggend element %d ontbreekt', $index));
        }
        return $children[$index];
    }

    /** Interpreteer de inhoud als een geneste DER-structuur (voor EXPLICIT-tags en OCTET STRING-wrappers). */
    public function inner(): Node
    {
        return Der::decode($this->value);
    }

    public function expectTag(int $tag, string $what = 'element'): self
    {
        if ($this->tag !== $tag) {
            throw new Asn1Exception(sprintf('Verwachtte %s met tag 0x%02x, kreeg 0x%02x', $what, $tag, $this->tag));
        }
        return $this;
    }

    public function asOid(): string
    {
        $this->expectTag(Der::OID, 'OID');
        return Der::decodeOid($this->value);
    }

    /** Positieve integer als ruwe big-endian bytes, zonder voorloopnullen (minstens één byte). */
    public function asIntegerBytes(): string
    {
        $this->expectTag(Der::INTEGER, 'INTEGER');
        $v = ltrim($this->value, "\x00");
        return $v === '' ? "\x00" : $v;
    }

    public function asInt(): int
    {
        if ($this->tag !== Der::INTEGER && $this->tag !== Der::ENUMERATED) {
            throw new Asn1Exception('Verwachtte een INTEGER of ENUMERATED');
        }
        if ($this->value === '' || strlen($this->value) > 7) {
            throw new Asn1Exception('Integer buiten bereik');
        }
        $n = 0;
        foreach (str_split($this->value) as $byte) {
            $n = ($n << 8) | ord($byte);
        }
        if (ord($this->value[0]) & 0x80) {
            $n -= 1 << (8 * strlen($this->value));
        }
        return $n;
    }

    /** Inhoud van een BIT STRING zonder het byte met ongebruikte bits. */
    public function asBitStringBytes(): string
    {
        $this->expectTag(Der::BIT_STRING, 'BIT STRING');
        if ($this->value === '') {
            throw new Asn1Exception('Lege BIT STRING');
        }
        return substr($this->value, 1);
    }

    public function asTime(): \DateTimeImmutable
    {
        return Der::decodeTime($this);
    }

    public function asString(): string
    {
        return Der::decodeString($this);
    }
}
