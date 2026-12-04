<?php

declare(strict_types=1);

namespace HansDeBoeck\Eidtail\Tests\Support;

use HansDeBoeck\Eidtail\Certificate\TrustStore;
use HansDeBoeck\Eidtail\Clock\FixedClock;

/** Toegang tot tests/fixtures/simulator.json. */
final class Fixtures
{
    /** @var array<string, mixed>|null */
    private static ?array $data = null;

    /** @return array<string, mixed> */
    public static function card(string $keyType): array
    {
        if (self::$data === null) {
            $json = file_get_contents(__DIR__ . '/../fixtures/simulator.json');
            self::$data = json_decode((string) $json, true, 512, JSON_THROW_ON_ERROR);
        }
        return self::$data['cards'][$keyType];
    }

    /** @return array<string, mixed> */
    public static function authResponse(string $keyType): array
    {
        return self::card($keyType)['authentication']['response'];
    }

    public static function challenge(string $keyType): string
    {
        return self::card($keyType)['authentication']['challenge'];
    }

    /** Enkel de test-root van de simulator. */
    public static function trustStore(string $keyType): TrustStore
    {
        return new TrustStore([self::card($keyType)['root']]);
    }

    /** De klok op het tijdstip van de aanmelding, plus $offset seconden. */
    public static function clock(string $keyType, int $offset = 0): FixedClock
    {
        $time = new \DateTimeImmutable(self::authResponse($keyType)['time']);
        return new FixedClock($time->modify(sprintf('%+d seconds', $offset)));
    }

    /** @return iterable<string, array{string}> */
    public static function keyTypes(): iterable
    {
        yield 'RSA 2048' => ['rsa'];
        yield 'EC P-384' => ['ec'];
    }
}
