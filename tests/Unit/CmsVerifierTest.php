<?php

declare(strict_types=1);

namespace HansDeBoeck\Eidtail\Tests\Unit;

use HansDeBoeck\Eidtail\Certificate\TrustStore;
use HansDeBoeck\Eidtail\Clock\FixedClock;
use HansDeBoeck\Eidtail\Revocation\NullChecker;
use HansDeBoeck\Eidtail\Signature\CmsVerifier;
use HansDeBoeck\Eidtail\Tests\Support\Fixtures;
use HansDeBoeck\Eidtail\VerificationException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class CmsVerifierTest extends TestCase
{
    public static function keyTypes(): iterable
    {
        return Fixtures::keyTypes();
    }

    private function verifier(string $keyType, ?TrustStore $trust = null): CmsVerifier
    {
        return new CmsVerifier($trust ?? Fixtures::trustStore($keyType), new NullChecker(), Fixtures::clock($keyType));
    }

    private function expectCode(string $code, callable $fn): void
    {
        try {
            $fn();
            self::fail('Verwachtte code ' . $code);
        } catch (VerificationException $e) {
            self::assertSame($code, $e->getErrorCode(), $e->getMessage());
        }
    }

    #[DataProvider('keyTypes')]
    public function testValidSignature(string $keyType): void
    {
        $card = Fixtures::card($keyType);
        $result = $this->verifier($keyType)->verify($card['cms']['signature'], base64_decode($card['cms']['content']));

        self::assertSame('Alice Specimen (Signature)', $result->signerName);
        self::assertSame('90010128530', $result->signerSerialNumber);
        self::assertSame($keyType === 'ec' ? 'sha384' : 'sha256', $result->digestAlgorithm);
        self::assertTrue($result->nonRepudiation);
        self::assertNotNull($result->signingTime);
        self::assertCount(3, $result->chain);
        self::assertSame(\HansDeBoeck\Eidtail\Certificate\Certificate::load($card['root'])->fingerprint(), $result->chain[2]->fingerprint());
        self::assertSame('unchecked', $result->revocation);
    }

    #[DataProvider('keyTypes')]
    public function testAcceptsDerAndPem(string $keyType): void
    {
        $card = Fixtures::card($keyType);
        $der = base64_decode($card['cms']['signature']);
        $content = base64_decode($card['cms']['content']);
        $pem = "-----BEGIN CMS-----\n" . chunk_split(base64_encode($der), 64, "\n") . "-----END CMS-----\n";
        self::assertSame('sha' . ($keyType === 'ec' ? '384' : '256'), $this->verifier($keyType)->verify($der, $content)->digestAlgorithm);
        self::assertSame('Alice Specimen (Signature)', $this->verifier($keyType)->verify($pem, $content)->signerName);
    }

    #[DataProvider('keyTypes')]
    public function testModifiedContentFails(string $keyType): void
    {
        $card = Fixtures::card($keyType);
        $this->expectCode(VerificationException::DIGEST_MISMATCH, fn () => $this->verifier($keyType)->verify($card['cms']['signature'], base64_decode($card['cms']['content']) . 'x'));
    }

    #[DataProvider('keyTypes')]
    public function testModifiedSignatureFails(string $keyType): void
    {
        $card = Fixtures::card($keyType);
        $der = base64_decode($card['cms']['signature']);
        // De handtekening staat achteraan de SignerInfo.
        $der[strlen($der) - 5] = chr(ord($der[strlen($der) - 5]) ^ 0x01);
        $this->expectCode(VerificationException::SIGNATURE_INVALID, fn () => $this->verifier($keyType)->verify($der, base64_decode($card['cms']['content'])));
    }

    #[DataProvider('keyTypes')]
    public function testUntrustedRootFails(string $keyType): void
    {
        $card = Fixtures::card($keyType);
        $this->expectCode(VerificationException::CHAIN_UNTRUSTED, fn () => $this->verifier($keyType, TrustStore::belgium())->verify($card['cms']['signature'], base64_decode($card['cms']['content'])));
    }

    public function testExpiredCertificateFails(): void
    {
        $card = Fixtures::card('rsa');
        $verifier = new CmsVerifier(Fixtures::trustStore('rsa'), new NullChecker(), new FixedClock('2032-01-01T00:00:00Z'));
        $this->expectCode(VerificationException::CERTIFICATE_EXPIRED, fn () => $verifier->verify($card['cms']['signature'], base64_decode($card['cms']['content'])));
        // Met een expliciet tijdstip lukt het wel.
        self::assertSame('sha256', $verifier->verify($card['cms']['signature'], base64_decode($card['cms']['content']), new \DateTimeImmutable('2027-01-01T00:00:00Z'))->digestAlgorithm);
    }

    public function testGarbageIsMalformed(): void
    {
        $this->expectCode(VerificationException::MALFORMED, fn () => $this->verifier('rsa')->verify('dit is geen handtekening', 'x'));
        $this->expectCode(VerificationException::MALFORMED, fn () => $this->verifier('rsa')->verify("\x30\x03\x02\x01", 'x'));
    }
}
