<?php

declare(strict_types=1);

namespace HansDeBoeck\Eidtail\Identity;

/** Datums zoals ze op de Belgische eID staan. */
final class Dates
{
    /** Maandafkortingen op Nederlandstalige, Franstalige en Duitstalige kaarten (zonder accenten). */
    private const MONTHS = [
        'JAN' => 1, 'JANV' => 1, 'JANVIER' => 1, 'JANUARI' => 1, 'JANUAR' => 1,
        'FEB' => 2, 'FEV' => 2, 'FEVR' => 2, 'FEBRUARI' => 2, 'FEVRIER' => 2, 'FEBRUAR' => 2,
        'MAA' => 3, 'MAAR' => 3, 'MAART' => 3, 'MARS' => 3, 'MAR' => 3, 'MARZ' => 3,
        'APR' => 4, 'AVR' => 4, 'AVRIL' => 4, 'APRIL' => 4,
        'MEI' => 5, 'MAI' => 5,
        'JUN' => 6, 'JUIN' => 6, 'JUNI' => 6,
        'JUL' => 7, 'JUIL' => 7, 'JULI' => 7, 'JUILLET' => 7,
        'AUG' => 8, 'AOU' => 8, 'AOUT' => 8, 'AUGUSTUS' => 8, 'AUGUST' => 8,
        'SEP' => 9, 'SEPT' => 9, 'SEPTEMBER' => 9, 'SEPTEMBRE' => 9,
        'OKT' => 10, 'OCT' => 10, 'OKTOBER' => 10, 'OCTOBRE' => 10,
        'NOV' => 11, 'NOVEMBER' => 11, 'NOVEMBRE' => 11,
        'DEC' => 12, 'DEZ' => 12, 'DECEMBER' => 12, 'DECEMBRE' => 12, 'DEZEMBER' => 12,
    ];

    private const ACCENTS = [
        'Ä' => 'A', 'ä' => 'A', 'É' => 'E', 'é' => 'E', 'È' => 'E', 'è' => 'E', 'Ê' => 'E', 'ê' => 'E',
        'Û' => 'U', 'û' => 'U', 'Ü' => 'U', 'ü' => 'U', 'Ô' => 'O', 'ô' => 'O', 'Ö' => 'O', 'ö' => 'O',
        'Â' => 'A', 'â' => 'A', 'À' => 'A', 'à' => 'A', 'Î' => 'I', 'î' => 'I', 'Ï' => 'I', 'ï' => 'I',
    ];

    /**
     * Geboortedatum: "15 JAN 1985", "15.JAN.1985", "15 MÄR 1985" -> "1985-01-15".
     * Enkel een jaar ("1985") blijft "1985". Onbekend formaat: null.
     */
    public static function parseBirthDate(?string $raw): ?string
    {
        if ($raw === null || trim($raw) === '') {
            return null;
        }
        $s = strtoupper(strtr($raw, self::ACCENTS));
        $s = trim((string) preg_replace('/\s+/', ' ', (string) preg_replace('/[.\-\/]/', ' ', $s)));
        if (preg_match('/^(\d{1,2}) ([A-Z]+) (\d{4})$/', $s, $m)) {
            $month = self::MONTHS[$m[2]] ?? null;
            return $month === null ? null : sprintf('%s-%02d-%02d', $m[3], $month, (int) $m[1]);
        }
        if (preg_match('/^(\d{1,2}) (\d{1,2}) (\d{4})$/', $s, $m)) {
            return sprintf('%s-%02d-%02d', $m[3], (int) $m[2], (int) $m[1]);
        }
        if (preg_match('/^(\d{4})$/', $s, $m)) {
            return $m[1];
        }
        return null;
    }

    /** Geldigheidsdatum van de kaart: "01.02.2020" -> "2020-02-01". */
    public static function parseCardDate(?string $raw): ?string
    {
        if ($raw === null || !preg_match('/^(\d{1,2})[.\-\/ ](\d{1,2})[.\-\/ ](\d{4})$/', trim($raw), $m)) {
            return null;
        }
        return sprintf('%s-%02d-%02d', $m[3], (int) $m[2], (int) $m[1]);
    }
}
