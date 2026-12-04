<?php

declare(strict_types=1);

namespace HansDeBoeck\Eidtail\Pdf;

use HansDeBoeck\Eidtail\Certificate\TrustStore;
use HansDeBoeck\Eidtail\Clock\Clock;
use HansDeBoeck\Eidtail\Clock\SystemClock;
use HansDeBoeck\Eidtail\Revocation\Checker;
use HansDeBoeck\Eidtail\Signature\CmsVerifier;
use HansDeBoeck\Eidtail\VerificationException;

/**
 * Controleert de handtekeningen in een PDF (PAdES: ETSI.CAdES.detached, en
 * adbe.pkcs7.detached), zoals eid.deboeck.dev en Acrobat ze maken.
 *
 * Per handtekening:
 *   1. /ByteRange begint bij 0 en de ruimte ertussen is precies /Contents;
 *   2. de CMS in /Contents klopt over de bytes van het ByteRange (CmsVerifier:
 *      handtekening, keten, intrekking);
 *   3. of de handtekening het hele bestand dekt.
 *
 * Een PDF met meerdere handtekeningen (incrementele updates) is geldig als
 * elke handtekening klopt en de laatste het hele bestand dekt.
 */
final class PadesVerifier
{
    private const SUB_FILTERS = ['ETSI.CAdES.detached', 'adbe.pkcs7.detached'];

    private CmsVerifier $cms;
    private Clock $clock;

    public function __construct(?TrustStore $trustStore = null, ?Checker $revocation = null, ?Clock $clock = null)
    {
        $this->clock = $clock ?? new SystemClock();
        $this->cms = new CmsVerifier($trustStore, $revocation, $this->clock);
    }

    /**
     * @param string $pdf de bytes van het bestand
     * @param \DateTimeInterface|null $at tijdstip voor de geldigheid van de keten; standaard /M van de handtekening, anders nu
     * @throws VerificationException NO_SIGNATURE als er geen handtekening in staat
     */
    public function verify(string $pdf, ?\DateTimeInterface $at = null): PadesResult
    {
        $signatures = [];
        foreach ($this->find($pdf) as $found) {
            $result = null;
            $error = null;
            try {
                if ($found['subFilter'] !== null && !in_array($found['subFilter'], self::SUB_FILTERS, true)) {
                    throw new VerificationException(VerificationException::UNSUPPORTED, sprintf('Het handtekeningformaat %s wordt niet ondersteund', $found['subFilter']));
                }
                $result = $this->cms->verify($found['cms'], $found['signedBytes'], $at ?? $found['time'] ?? $this->clock->now());
            } catch (VerificationException $e) {
                $error = $e;
            }
            $signatures[] = new PdfSignature(
                byteRange: $found['byteRange'],
                subFilter: $found['subFilter'],
                coversWholeFile: $found['coversWholeFile'],
                time: $found['time'],
                name: $found['name'],
                reason: $found['reason'],
                location: $found['location'],
                result: $result,
                error: $error,
            );
        }
        if ($signatures === []) {
            throw new VerificationException(VerificationException::NO_SIGNATURE, 'De PDF bevat geen handtekening');
        }
        return new PadesResult($signatures);
    }

    /**
     * @return list<array{byteRange: array{int, int, int, int}, cms: string, signedBytes: string, coversWholeFile: bool, subFilter: ?string, time: ?\DateTimeImmutable, name: ?string, reason: ?string, location: ?string}>
     */
    private function find(string $pdf): array
    {
        $length = strlen($pdf);
        preg_match_all('/\/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]/', $pdf, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE);
        $out = [];
        foreach ($matches as $m) {
            [$a, $b, $c, $d] = array_map(static fn (array $g): int => (int) $g[0], array_slice($m, 1, 4));
            if ($a !== 0 || $b <= 0 || $c <= $b + 1 || $c + $d > $length || $pdf[$b] !== '<' || $pdf[$c - 1] !== '>') {
                continue;
            }
            $hex = preg_replace('/\s+/', '', substr($pdf, $b + 1, $c - $b - 2));
            if ($hex === null || $hex === '' || strlen($hex) % 2 !== 0 || !ctype_xdigit($hex)) {
                continue;
            }
            $cms = $this->trimDer((string) hex2bin($hex));
            if ($cms === null) {
                continue;
            }
            $position = $m[0][1];
            $dictStart = strrpos(substr($pdf, 0, $position), '<<');
            $dictEnd = strpos($pdf, '>>', max($c, $position));
            $dict = substr($pdf, $dictStart === false ? 0 : $dictStart, $dictEnd === false ? 2000 : $dictEnd + 2 - ($dictStart === false ? 0 : $dictStart));
            preg_match('/\/SubFilter\s*\/([A-Za-z0-9.]+)/', $dict, $sf);
            $out[] = [
                'byteRange' => [$a, $b, $c, $d],
                'cms' => $cms,
                'signedBytes' => substr($pdf, 0, $b) . substr($pdf, $c, $d),
                'coversWholeFile' => $c + $d === $length,
                'subFilter' => $sf[1] ?? null,
                'time' => self::pdfDate(self::stringValue($dict, 'M')),
                'name' => self::stringValue($dict, 'Name'),
                'reason' => self::stringValue($dict, 'Reason'),
                'location' => self::stringValue($dict, 'Location'),
            ];
        }
        return $out;
    }

    /** De DER-structuur zonder de nullen die /Contents opvullen, of null als het geen SEQUENCE is. */
    private function trimDer(string $bytes): ?string
    {
        if (strlen($bytes) < 2 || $bytes[0] !== "\x30") {
            return null;
        }
        $first = ord($bytes[1]);
        if ($first < 0x80) {
            $total = 2 + $first;
        } else {
            $n = $first & 0x7f;
            if ($n === 0 || $n > 4 || strlen($bytes) < 2 + $n) {
                return null;
            }
            $len = 0;
            for ($i = 0; $i < $n; $i++) {
                $len = ($len << 8) | ord($bytes[2 + $i]);
            }
            $total = 2 + $n + $len;
        }
        return $total <= strlen($bytes) ? substr($bytes, 0, $total) : null;
    }

    /** Tekstwaarde van /Key: (letterlijk) of <hex>, met UTF-16BE (FEFF) of PDFDocEncoding (benaderd als latin1). */
    private static function stringValue(string $dict, string $key): ?string
    {
        if (!preg_match('/\/' . $key . '\s*(\((?:\\\\.|[^\\\\)])*\)|<[0-9A-Fa-f\s]*>)/s', $dict, $m)) {
            return null;
        }
        if ($m[1][0] === '<') {
            $bytes = (string) hex2bin((string) preg_replace('/\s+/', '', substr($m[1], 1, -1)));
        } else {
            $bytes = (string) preg_replace_callback('/\\\\([nrtbf()\\\\])/', static fn (array $e): string => ['n' => "\n", 'r' => "\r", 't' => "\t", 'b' => "\x08", 'f' => "\f"][$e[1]] ?? $e[1], substr($m[1], 1, -1));
        }
        if (str_starts_with($bytes, "\xFE\xFF")) {
            return mb_convert_encoding(substr($bytes, 2), 'UTF-8', 'UTF-16BE');
        }
        return mb_convert_encoding($bytes, 'UTF-8', 'ISO-8859-1');
    }

    /** "D:20261116102000+01'00'" naar een tijdstip. */
    private static function pdfDate(?string $value): ?\DateTimeImmutable
    {
        if ($value === null || !preg_match("/^D:(\d{4})(\d{2})?(\d{2})?(\d{2})?(\d{2})?(\d{2})?([Z+-])?(\d{2})?'?(\d{2})?/", $value, $m)) {
            return null;
        }
        $offset = '+00:00';
        if (($m[7] ?? '') === '+' || ($m[7] ?? '') === '-') {
            $offset = sprintf('%s%02d:%02d', $m[7], (int) ($m[8] ?? 0), (int) ($m[9] ?? 0));
        }
        $text = sprintf('%04d-%02d-%02dT%02d:%02d:%02d%s', (int) $m[1], (int) (($m[2] ?? '') ?: 1), (int) (($m[3] ?? '') ?: 1), (int) ($m[4] ?? 0), (int) ($m[5] ?? 0), (int) ($m[6] ?? 0), $offset);
        $date = \DateTimeImmutable::createFromFormat('Y-m-d\TH:i:sP', $text);
        return $date === false ? null : $date;
    }
}
