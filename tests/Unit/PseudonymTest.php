<?php

declare(strict_types=1);

namespace HansDeBoeck\Eidtail\Tests\Unit;

use HansDeBoeck\Eidtail\Pseudonym;
use HansDeBoeck\Eidtail\Tests\Support\Fixtures;
use PHPUnit\Framework\TestCase;

final class PseudonymTest extends TestCase
{
    public function testFixedTestVector(): void
    {
        self::assertSame('Pc4bUUHsMjr8OyIGZCUtorZvy3m07WFPBj4CyeHJDes', Pseudonym::derive('90010128530', 'BE', 'https://login.voorbeeld.be'));
    }

    public function testSameAsTheApp(): void
    {
        $p = Fixtures::card('ec')['pseudonym'];
        self::assertSame($p['value'], Pseudonym::derive($p['nationalNumber'], 'BE', $p['origin']));
    }

    public function testNormalizesNumberCountryAndHost(): void
    {
        self::assertSame(
            'Pc4bUUHsMjr8OyIGZCUtorZvy3m07WFPBj4CyeHJDes',
            Pseudonym::derive('90.01.01-285.30', 'be', 'https://Login.Voorbeeld.BE:443'),
        );
    }

    public function testDifferentPerWebsite(): void
    {
        self::assertNotSame(
            Pseudonym::derive('90010128530', 'BE', 'https://login.voorbeeld.be'),
            Pseudonym::derive('90010128530', 'BE', 'https://www.voorbeeld.be'),
        );
    }

    public function testOnlyHttps(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        Pseudonym::derive('90010128530', 'BE', 'http://login.voorbeeld.be');
    }
}
