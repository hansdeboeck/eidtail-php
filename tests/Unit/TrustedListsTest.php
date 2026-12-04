<?php

declare(strict_types=1);

namespace HansDeBoeck\Eidtail\Tests\Unit;

use HansDeBoeck\Eidtail\Certificate\Certificate;
use HansDeBoeck\Eidtail\Clock\FixedClock;
use HansDeBoeck\Eidtail\TrustedList\Fetcher;
use HansDeBoeck\Eidtail\TrustedList\TrustedLists;
use HansDeBoeck\Eidtail\VerificationException;
use PHPUnit\Framework\TestCase;

/**
 * Tegen een momentopname van de echte lijsten (tests/fixtures/trusted-lists,
 * opgehaald op 2026-12-04): de handtekeningen zijn die van de Europese
 * Commissie, de FOD Economie en de Estse toezichthouder.
 */
final class TrustedListsTest extends TestCase
{
    private const URLS = [
        TrustedLists::LOTL_URL => 'lotl.xml',
        'https://tsl.belgium.be/tsl-be.xml' => 'be.xml',
        'https://sr.riik.ee/tsl/estonian-tsl.xml' => 'ee.xml',
    ];

    private string $cache;

    protected function setUp(): void
    {
        $this->cache = sys_get_temp_dir() . '/eidtail-tl-' . bin2hex(random_bytes(4)) . '/cache.json';
    }

    protected function tearDown(): void
    {
        @unlink($this->cache);
        @rmdir(dirname($this->cache));
    }

    /** @param array<string, callable(string): string> $changes */
    private function lists(array $changes = []): TrustedLists
    {
        $fetcher = new class (self::URLS, $changes) implements Fetcher {
            /** @param array<string, string> $files @param array<string, callable(string): string> $changes */
            public function __construct(private array $files, private array $changes)
            {
            }

            public function get(string $url): string
            {
                if (!isset($this->files[$url])) {
                    throw new \RuntimeException('Niet in de test: ' . $url);
                }
                $xml = (string) file_get_contents(__DIR__ . '/../fixtures/trusted-lists/' . $this->files[$url]);
                return isset($this->changes[$url]) ? ($this->changes[$url])($xml) : $xml;
            }
        };
        return new TrustedLists($this->cache, $fetcher, new FixedClock(new \DateTimeImmutable('2026-12-04T20:00:00Z')));
    }

    /** @return list<string> */
    private function names(TrustedLists $lists, ?array $territories = null): array
    {
        return array_map(static fn (Certificate $c): string => (string) $c->subjectValue('CN'), $lists->trustStore($territories)->roots());
    }

    public function testRefreshLoadsBelgiumAndEstonia(): void
    {
        $lists = $this->lists();
        $report = $lists->refresh(['BE', 'EE']);

        self::assertSame(['BE', 'EE'], $report['updated']);
        self::assertSame([], $report['failed']);
        $names = $this->names($lists);
        self::assertContains('Belgium Root CA6', $names);
        self::assertContains('ESTEID2018', $names);
        self::assertContains('itsme Sign Issuing CA G2', $names);
        $summary = $lists->summary();
        self::assertSame(['BE', 'EE'], array_keys($summary));
        self::assertGreaterThan(10, $summary['BE']['anchors']);
    }

    public function testTrustStoreForOneTerritory(): void
    {
        $lists = $this->lists();
        $lists->refresh(['BE', 'EE']);

        $names = $this->names($lists, ['BE']);
        self::assertContains('Belgium Root CA4', $names);
        self::assertNotContains('ESTEID2018', $names);
    }

    public function testChangedNationalListKeepsThePreviousVersion(): void
    {
        $this->lists()->refresh(['BE', 'EE']);
        $tampered = $this->lists(['https://sr.riik.ee/tsl/estonian-tsl.xml' => static fn (string $xml): string => str_replace('ESTEID', 'ESTE1D', $xml)]);

        $report = $tampered->refresh(['BE', 'EE']);

        self::assertSame(['BE'], $report['updated']);
        self::assertArrayHasKey('EE', $report['failed']);
        self::assertContains('ESTEID2018', $this->names($tampered));
    }

    public function testChangedListOfListsIsRefused(): void
    {
        $lists = $this->lists([TrustedLists::LOTL_URL => static fn (string $xml): string => str_replace('https://tsl.belgium.be/tsl-be.xml', 'https://aanvaller.example/tsl-be.xml', $xml)]);

        try {
            $lists->refresh(['BE']);
            self::fail('Verwachtte een geweigerde lijst van lijsten');
        } catch (VerificationException $e) {
            self::assertSame(VerificationException::DIGEST_MISMATCH, $e->getErrorCode());
        }
        self::assertFileDoesNotExist($this->cache);
    }

    public function testNoCacheYet(): void
    {
        $this->expectException(\RuntimeException::class);
        $this->lists()->trustStore();
    }
}
