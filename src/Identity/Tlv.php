<?php

declare(strict_types=1);

namespace HansDeBoeck\Eidtail\Identity;

use HansDeBoeck\Eidtail\VerificationException;

/**
 * TLV-formaat van de Belgische eID-bestanden (identiteit, adres).
 *
 * Tag: 1 byte. Lengte: 7 bits per byte, bit 8 betekent "er volgt nog een
 * lengtebyte". De bestanden zijn achteraan met nullen opgevuld.
 */
final class Tlv
{
    /** @return array<int, string> tag -> waarde (bij dubbele tags de eerste) */
    public static function parse(string $bytes): array
    {
        $out = [];
        $i = 0;
        $n = strlen($bytes);
        while ($i < $n) {
            $tag = ord($bytes[$i]);
            if ($tag === 0 && trim(substr($bytes, $i), "\x00") === '') {
                break;
            }
            $i++;
            if ($i >= $n) {
                break;
            }
            $lenByte = ord($bytes[$i++]);
            $len = $lenByte & 0x7f;
            while ($lenByte & 0x80) {
                if ($i >= $n || $len > 0xffffff) {
                    throw new VerificationException(VerificationException::MALFORMED, 'Afgebroken TLV-lengte in het kaartbestand');
                }
                $lenByte = ord($bytes[$i++]);
                $len = ($len << 7) | ($lenByte & 0x7f);
            }
            if ($i + $len > $n) {
                throw new VerificationException(VerificationException::MALFORMED, sprintf('TLV-waarde voor tag %d loopt voorbij het einde van het kaartbestand', $tag));
            }
            if (!array_key_exists($tag, $out)) {
                $out[$tag] = substr($bytes, $i, $len);
            }
            $i += $len;
        }
        return $out;
    }
}
