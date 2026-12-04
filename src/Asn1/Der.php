<?php

declare(strict_types=1);

namespace HansDeBoeck\Eidtail\Asn1;

/**
 * Kleine DER-encoder en -decoder, net genoeg voor X.509, CMS en OCSP.
 *
 * De decoder aanvaardt enkel definite lengtes (DER), geen BER met
 * onbepaalde lengte.
 */
final class Der
{
    public const BOOLEAN = 0x01;
    public const INTEGER = 0x02;
    public const BIT_STRING = 0x03;
    public const OCTET_STRING = 0x04;
    public const NULL = 0x05;
    public const OID = 0x06;
    public const ENUMERATED = 0x0a;
    public const UTF8_STRING = 0x0c;
    public const PRINTABLE_STRING = 0x13;
    public const T61_STRING = 0x14;
    public const IA5_STRING = 0x16;
    public const UTC_TIME = 0x17;
    public const GENERALIZED_TIME = 0x18;
    public const BMP_STRING = 0x1e;
    public const SEQUENCE = 0x30;
    public const SET = 0x31;

    private const MAX_LENGTH = 64 * 1024 * 1024;

    // ---------------------------------------------------------------- decoderen

    /** Decodeer precies één element; extra bytes achteraan zijn een fout. */
    public static function decode(string $bytes): Node
    {
        $offset = 0;
        $node = self::read($bytes, $offset);
        if ($offset !== strlen($bytes)) {
            throw new Asn1Exception('Onverwachte bytes na het DER-element');
        }
        return $node;
    }

    /** @return list<Node> */
    public static function decodeAll(string $bytes): array
    {
        $out = [];
        $offset = 0;
        $len = strlen($bytes);
        while ($offset < $len) {
            $out[] = self::read($bytes, $offset);
        }
        return $out;
    }

    /** Lees één element vanaf $offset en schuif $offset op. */
    public static function read(string $bytes, int &$offset): Node
    {
        $total = strlen($bytes);
        $start = $offset;
        if ($offset + 2 > $total) {
            throw new Asn1Exception('DER-gegevens zijn afgebroken');
        }
        $tag = ord($bytes[$offset++]);
        if (($tag & 0x1f) === 0x1f) {
            throw new Asn1Exception('Tags van meer dan één byte worden niet ondersteund');
        }
        $first = ord($bytes[$offset++]);
        if ($first < 0x80) {
            $len = $first;
        } elseif ($first === 0x80) {
            throw new Asn1Exception('Onbepaalde lengte (BER) wordt niet ondersteund');
        } else {
            $n = $first & 0x7f;
            if ($n > 4 || $offset + $n > $total) {
                throw new Asn1Exception('Ongeldige DER-lengte');
            }
            $len = 0;
            for ($i = 0; $i < $n; $i++) {
                $len = ($len << 8) | ord($bytes[$offset++]);
            }
            if ($len < 0x80 || $len > self::MAX_LENGTH) {
                throw new Asn1Exception('Ongeldige DER-lengte');
            }
        }
        if ($offset + $len > $total) {
            throw new Asn1Exception('DER-waarde loopt voorbij het einde');
        }
        $value = substr($bytes, $offset, $len);
        $offset += $len;
        return new Node($tag, $value, substr($bytes, $start, $offset - $start));
    }

    public static function decodeOid(string $value): string
    {
        if ($value === '') {
            throw new Asn1Exception('Lege OID');
        }
        $arcs = [];
        $n = 0;
        $len = strlen($value);
        for ($i = 0; $i < $len; $i++) {
            $b = ord($value[$i]);
            if ($n > (PHP_INT_MAX >> 7)) {
                throw new Asn1Exception('OID-boog te groot');
            }
            $n = ($n << 7) | ($b & 0x7f);
            if (($b & 0x80) === 0) {
                $arcs[] = $n;
                $n = 0;
            } elseif ($i === $len - 1) {
                throw new Asn1Exception('Afgebroken OID');
            }
        }
        $first = $arcs[0];
        $head = $first < 40 ? [0, $first] : ($first < 80 ? [1, $first - 40] : [2, $first - 80]);
        return implode('.', array_merge($head, array_slice($arcs, 1)));
    }

    public static function decodeTime(Node $node): \DateTimeImmutable
    {
        $s = $node->value;
        if ($node->tag === self::UTC_TIME) {
            if (!preg_match('/^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/', $s, $m)) {
                throw new Asn1Exception('Ongeldige UTCTime');
            }
            $year = (int) $m[1];
            $year += $year < 50 ? 2000 : 1900;
            $iso = sprintf('%04d-%s-%sT%s:%s:%sZ', $year, $m[2], $m[3], $m[4], $m[5], $m[6]);
        } elseif ($node->tag === self::GENERALIZED_TIME) {
            if (!preg_match('/^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(?:\.\d+)?Z$/', $s, $m)) {
                throw new Asn1Exception('Ongeldige GeneralizedTime');
            }
            $iso = sprintf('%s-%s-%sT%s:%s:%sZ', $m[1], $m[2], $m[3], $m[4], $m[5], $m[6]);
        } else {
            throw new Asn1Exception('Verwachtte een tijdstip');
        }
        $dt = \DateTimeImmutable::createFromFormat('Y-m-d\TH:i:s\Z', $iso, new \DateTimeZone('UTC'));
        if ($dt === false) {
            throw new Asn1Exception('Ongeldig tijdstip');
        }
        return $dt;
    }

    /** Tekst uit de gangbare stringtypes, als UTF-8. */
    public static function decodeString(Node $node): string
    {
        switch ($node->tag) {
            case self::UTF8_STRING:
            case self::PRINTABLE_STRING:
            case self::IA5_STRING:
            case 0x12: // NumericString
            case 0x1a: // VisibleString
                return $node->value;
            case self::T61_STRING:
                // In de praktijk Latin-1.
                $out = '';
                foreach (str_split($node->value) as $c) {
                    $o = ord($c);
                    $out .= $o < 0x80 ? $c : chr(0xc0 | ($o >> 6)) . chr(0x80 | ($o & 0x3f));
                }
                return $out;
            case self::BMP_STRING:
                $out = '';
                $len = strlen($node->value);
                for ($i = 0; $i + 1 < $len; $i += 2) {
                    $out .= self::utf8Char((ord($node->value[$i]) << 8) | ord($node->value[$i + 1]));
                }
                return $out;
            default:
                throw new Asn1Exception(sprintf('Onbekend stringtype 0x%02x', $node->tag));
        }
    }

    private static function utf8Char(int $cp): string
    {
        if ($cp < 0x80) {
            return chr($cp);
        }
        if ($cp < 0x800) {
            return chr(0xc0 | ($cp >> 6)) . chr(0x80 | ($cp & 0x3f));
        }
        return chr(0xe0 | ($cp >> 12)) . chr(0x80 | (($cp >> 6) & 0x3f)) . chr(0x80 | ($cp & 0x3f));
    }

    // ---------------------------------------------------------------- encoderen

    public static function tlv(int $tag, string $value): string
    {
        return chr($tag) . self::length(strlen($value)) . $value;
    }

    public static function length(int $len): string
    {
        if ($len < 0x80) {
            return chr($len);
        }
        $bytes = ltrim(pack('N', $len), "\x00");
        return chr(0x80 | strlen($bytes)) . $bytes;
    }

    public static function sequence(string ...$parts): string
    {
        return self::tlv(self::SEQUENCE, implode('', $parts));
    }

    public static function set(string ...$parts): string
    {
        return self::tlv(self::SET, implode('', $parts));
    }

    public static function null(): string
    {
        return "\x05\x00";
    }

    public static function octetString(string $bytes): string
    {
        return self::tlv(self::OCTET_STRING, $bytes);
    }

    /** INTEGER uit ruwe big-endian bytes (positief) of uit een PHP-int. */
    public static function integer(string|int $value): string
    {
        if (is_int($value)) {
            if ($value < 0) {
                throw new \InvalidArgumentException('Negatieve integers worden niet ondersteund');
            }
            $bytes = ltrim(pack('J', $value), "\x00");
            $value = $bytes === '' ? "\x00" : $bytes;
        }
        $value = ltrim($value, "\x00");
        if ($value === '') {
            $value = "\x00";
        }
        if (ord($value[0]) & 0x80) {
            $value = "\x00" . $value;
        }
        return self::tlv(self::INTEGER, $value);
    }

    public static function oid(string $oid): string
    {
        $arcs = array_map('intval', explode('.', $oid));
        if (count($arcs) < 2) {
            throw new \InvalidArgumentException('Ongeldige OID: ' . $oid);
        }
        $out = self::base128($arcs[0] * 40 + $arcs[1]);
        foreach (array_slice($arcs, 2) as $arc) {
            $out .= self::base128($arc);
        }
        return self::tlv(self::OID, $out);
    }

    private static function base128(int $n): string
    {
        $out = chr($n & 0x7f);
        $n >>= 7;
        while ($n > 0) {
            $out = chr(0x80 | ($n & 0x7f)) . $out;
            $n >>= 7;
        }
        return $out;
    }

    /** [n] EXPLICIT: context-specifiek, constructed. */
    public static function explicit(int $n, string $content): string
    {
        return self::tlv(0xa0 | $n, $content);
    }
}
