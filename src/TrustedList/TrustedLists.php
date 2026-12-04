<?php

declare(strict_types=1);

namespace HansDeBoeck\Eidtail\TrustedList;

use HansDeBoeck\Eidtail\Certificate\Certificate;
use HansDeBoeck\Eidtail\Certificate\TrustStore;
use HansDeBoeck\Eidtail\Clock\Clock;
use HansDeBoeck\Eidtail\Clock\SystemClock;
use HansDeBoeck\Eidtail\VerificationException;

/**
 * De gekwalificeerde CA's uit de EU Trusted List, met een cache op schijf.
 *
 *   $lists = new TrustedLists(storage_path('app/eidtail/trusted-lists.json'));
 *   $lists->refresh();                 // geplande taak, bv. dagelijks
 *   $trust = $lists->trustStore();     // voor Verifier, CmsVerifier, PadesVerifier
 *
 * refresh() haalt de Europese lijst van lijsten op en controleert haar
 * handtekening met de meegeleverde certificaten van de Europese Commissie
 * (resources/lotl) en de certificaten die een eerder gecontroleerde lijst
 * aankondigde. Daarna elke nationale lijst, gecontroleerd met de
 * certificaten uit de lijst van lijsten. Een land dat niet lukt, houdt zijn
 * laatste goede versie; lukt de lijst van lijsten niet, dan blijft de cache
 * ongewijzigd.
 */
final class TrustedLists
{
    public const LOTL_URL = 'https://ec.europa.eu/tools/lotl/eu-lotl.xml';
    private const VERSION = 1;

    private Fetcher $fetcher;
    private Clock $clock;

    public function __construct(
        private readonly string $cacheFile,
        ?Fetcher $fetcher = null,
        ?Clock $clock = null,
        private readonly string $lotlUrl = self::LOTL_URL,
    ) {
        $this->fetcher = $fetcher ?? new HttpFetcher();
        $this->clock = $clock ?? new SystemClock();
    }

    /**
     * @param list<string>|null $territories enkel deze landen (bv. ['BE', 'EE']); null voor alle
     * @return array{updated: list<string>, failed: array<string, string>}
     * @throws VerificationException|\RuntimeException als de lijst van lijsten niet opgehaald of gecontroleerd kan worden
     */
    public function refresh(?array $territories = null): array
    {
        $cache = $this->read() ?? ['version' => self::VERSION, 'lotl' => ['sequence' => 0, 'signers' => []], 'territories' => []];

        $lotl = TrustedListParser::load($this->fetcher->get($this->lotlUrl));
        XmlSignature::verify($lotl, [...self::pinnedSigners(), ...array_map(Certificate::load(...), $cache['lotl']['signers'])]);
        $lotlScheme = TrustedListParser::scheme($lotl);
        if ($lotlScheme['sequence'] < $cache['lotl']['sequence']) {
            throw new VerificationException(VerificationException::MALFORMED, sprintf('De lijst van lijsten is ouder (%d) dan de vorige (%d)', $lotlScheme['sequence'], $cache['lotl']['sequence']));
        }
        $pointers = TrustedListParser::pointers($lotl);
        $cache['lotl'] = [
            'sequence' => $lotlScheme['sequence'],
            'nextUpdate' => $lotlScheme['nextUpdate'],
            'signers' => array_map(static fn (Certificate $c): string => $c->toPem(), $pointers['EU']['signers'] ?? []),
        ];
        unset($pointers['EU']);

        $wanted = $territories === null ? null : array_map('strtoupper', $territories);
        $updated = [];
        $failed = [];
        foreach ($pointers as $territory => $pointer) {
            if ($wanted !== null && !in_array($territory, $wanted, true)) {
                continue;
            }
            try {
                $cache['territories'][$territory] = $this->territory($territory, $pointer, $cache['territories'][$territory] ?? null);
                $updated[] = $territory;
            } catch (\Throwable $e) {
                $failed[$territory] = $e->getMessage();
            }
        }
        $cache['updated'] = $this->clock->now()->format(DATE_ATOM);
        $cache['failed'] = $failed;
        $this->write($cache);

        return ['updated' => $updated, 'failed' => $failed];
    }

    /**
     * Een TrustStore met de gekwalificeerde CA's uit de cache, plus de
     * meegeleverde Belgische roots.
     *
     * @param list<string>|null $territories enkel deze landen; null voor alle
     * @throws \RuntimeException als er nog geen cache is
     */
    public function trustStore(?array $territories = null): TrustStore
    {
        $cache = $this->read() ?? throw new \RuntimeException(sprintf('Er is nog geen vertrouwenslijst in %s; roep eerst refresh() aan', $this->cacheFile));
        $wanted = $territories === null ? null : array_map('strtoupper', $territories);
        $anchors = [];
        foreach ($cache['territories'] as $territory => $data) {
            if ($wanted !== null && !in_array($territory, $wanted, true)) {
                continue;
            }
            foreach ($data['anchors'] as $anchor) {
                $anchors[] = $anchor['pem'];
            }
        }
        return TrustStore::belgium()->withAnchors($anchors);
    }

    /**
     * Wat er in de cache staat, per land: aantal CA's, volgnummer en tijdstippen.
     *
     * @return array<string, array{anchors: int, sequence: int, issued: ?string, nextUpdate: ?string, fetched: string}>
     */
    public function summary(): array
    {
        $out = [];
        foreach (($this->read()['territories'] ?? []) as $territory => $data) {
            $out[$territory] = [
                'anchors' => count($data['anchors']),
                'sequence' => $data['sequence'],
                'issued' => $data['issued'],
                'nextUpdate' => $data['nextUpdate'],
                'fetched' => $data['fetched'],
            ];
        }
        ksort($out);
        return $out;
    }

    /**
     * @param array{url: string, signers: list<Certificate>} $pointer
     * @param array<string, mixed>|null $previous
     * @return array<string, mixed>
     */
    private function territory(string $territory, array $pointer, ?array $previous): array
    {
        $doc = TrustedListParser::load($this->fetcher->get($pointer['url']));
        XmlSignature::verify($doc, $pointer['signers']);
        $scheme = TrustedListParser::scheme($doc);
        if ($scheme['territory'] !== '' && $scheme['territory'] !== $territory && !($territory === 'EL' && $scheme['territory'] === 'GR')) {
            throw new VerificationException(VerificationException::MALFORMED, sprintf('De lijst op %s is van %s, niet van %s', $pointer['url'], $scheme['territory'], $territory));
        }
        if ($previous !== null && $scheme['sequence'] < $previous['sequence']) {
            throw new VerificationException(VerificationException::MALFORMED, sprintf('De lijst van %s is ouder (%d) dan de vorige (%d)', $territory, $scheme['sequence'], $previous['sequence']));
        }
        return [
            'url' => $pointer['url'],
            'sequence' => $scheme['sequence'],
            'issued' => $scheme['issued'],
            'nextUpdate' => $scheme['nextUpdate'],
            'fetched' => $this->clock->now()->format(DATE_ATOM),
            'anchors' => array_map(static fn (array $ca): array => [
                'pem' => $ca['certificate']->toPem(),
                'provider' => $ca['provider'],
                'service' => $ca['service'],
            ], TrustedListParser::qualifiedCas($doc)),
        ];
    }

    /** @return list<Certificate> */
    private static function pinnedSigners(): array
    {
        return Certificate::loadAllPem((string) file_get_contents(dirname(__DIR__, 2) . '/resources/lotl/signers.pem'));
    }

    /** @return array<string, mixed>|null */
    private function read(): ?array
    {
        if (!is_file($this->cacheFile)) {
            return null;
        }
        $data = json_decode((string) file_get_contents($this->cacheFile), true);
        return is_array($data) && ($data['version'] ?? null) === self::VERSION ? $data : null;
    }

    /** @param array<string, mixed> $cache */
    private function write(array $cache): void
    {
        $dir = dirname($this->cacheFile);
        if (!is_dir($dir) && !mkdir($dir, 0775, true) && !is_dir($dir)) {
            throw new \RuntimeException(sprintf('De map %s kon niet aangemaakt worden', $dir));
        }
        $tmp = $this->cacheFile . '.' . bin2hex(random_bytes(4)) . '.tmp';
        file_put_contents($tmp, json_encode($cache, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR));
        rename($tmp, $this->cacheFile);
    }
}
