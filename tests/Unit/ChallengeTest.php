<?php

declare(strict_types=1);

namespace HansDeBoeck\Eidtail\Tests\Unit;

use HansDeBoeck\Eidtail\Authentication\Challenge;
use HansDeBoeck\Eidtail\Authentication\Message;
use HansDeBoeck\Eidtail\Tests\Support\Fixtures;
use PHPUnit\Framework\TestCase;

final class ChallengeTest extends TestCase
{
    public function testGeneratedChallengeMatchesTheAppRule(): void
    {
        $a = Challenge::generate();
        $b = Challenge::generate();
        self::assertSame(43, strlen($a));
        self::assertMatchesRegularExpression('/^[A-Za-z0-9._~+\/=-]{16,512}$/', $a);
        self::assertTrue(Challenge::isValid($a));
        self::assertNotSame($a, $b);
    }

    public function testInvalidChallenges(): void
    {
        self::assertFalse(Challenge::isValid('kort'));
        self::assertFalse(Challenge::isValid(str_repeat('a', 513)));
        self::assertFalse(Challenge::isValid("abcdefghijklmnop\nx"));
        self::assertFalse(Challenge::isValid(null));
    }

    public function testMessageBytesMatchTheApp(): void
    {
        foreach (['rsa', 'ec'] as $keyType) {
            $r = Fixtures::authResponse($keyType);
            self::assertSame(base64_decode($r['message']), Message::build($r['origin'], $r['challenge'], $r['time']));
        }
    }
}
