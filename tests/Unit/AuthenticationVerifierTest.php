<?php

declare(strict_types=1);

namespace HansDeBoeck\Eidtail\Tests\Unit;

use HansDeBoeck\Eidtail\Authentication\Verifier;
use HansDeBoeck\Eidtail\Certificate\TrustStore;
use HansDeBoeck\Eidtail\Revocation\NullChecker;
use HansDeBoeck\Eidtail\Signature\CmsVerifier;
use HansDeBoeck\Eidtail\Tests\Support\Fixtures;
use HansDeBoeck\Eidtail\VerificationException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class AuthenticationVerifierTest extends TestCase
{
    private const ORIGIN = 'https://login.voorbeeld.be';
    private const PSEUDONYM = 'Pc4bUUHsMjr8OyIGZCUtorZvy3m07WFPBj4CyeHJDes';

    public static function keyTypes(): iterable
    {
        return Fixtures::keyTypes();
    }

    private function verifier(string $keyType, int $clockOffset = 0): Verifier
    {
        return new Verifier(Fixtures::trustStore($keyType), new NullChecker(), Fixtures::clock($keyType, $clockOffset));
    }

    /** @param array<string, mixed> $response */
    private function expectFailure(string $code, Verifier $verifier, array $response, string $origin, string $challenge): void
    {
        try {
            $verifier->verify($response, $origin, $challenge);
            self::fail('Verwachtte een VerificationException met code ' . $code);
        } catch (VerificationException $e) {
            self::assertSame($code, $e->getErrorCode(), $e->getMessage());
            self::assertNotSame('', $e->getMessage());
        }
    }

    #[DataProvider('keyTypes')]
    public function testValidAuthenticationSucceeds(string $keyType): void
    {
        $result = $this->verifier($keyType)->verify(Fixtures::authResponse($keyType), self::ORIGIN, Fixtures::challenge($keyType));

        self::assertSame(self::PSEUDONYM, $result->pseudonym);
        self::assertSame('BE', $result->country);
        self::assertSame('Alice Specimen', $result->name);
        self::assertSame('Alice Geldig', $result->givenName);
        self::assertSame('Specimen', $result->surname);
        self::assertSame('unchecked', $result->revocation);
        self::assertSame(Fixtures::authResponse($keyType)['time'], $result->time->format('Y-m-d\TH:i:s\Z'));
        self::assertMatchesRegularExpression('/^[0-9a-f]{64}$/', $result->certificateFingerprint);
        self::assertNull($result->nationalNumber, 'het rijksregisternummer mag er niet in zitten tenzij gevraagd');
        self::assertArrayNotHasKey('nationalNumber', $result->toArray());
    }

    #[DataProvider('keyTypes')]
    public function testNationalNumberOnlyWhenAsked(string $keyType): void
    {
        $result = $this->verifier($keyType)->withNationalNumber()->verify(Fixtures::authResponse($keyType), self::ORIGIN, Fixtures::challenge($keyType));
        self::assertSame('90010128530', $result->nationalNumber);
    }

    #[DataProvider('keyTypes')]
    public function testClockSkewWithinMarginSucceeds(string $keyType): void
    {
        $this->verifier($keyType, 299)->verify(Fixtures::authResponse($keyType), self::ORIGIN, Fixtures::challenge($keyType));
        $this->verifier($keyType, -299)->verify(Fixtures::authResponse($keyType), self::ORIGIN, Fixtures::challenge($keyType));
        $this->addToAssertionCount(2);
    }

    public function testExpectedOriginIsNormalized(): void
    {
        $result = $this->verifier('rsa')->verify(Fixtures::authResponse('rsa'), 'https://Login.Voorbeeld.be:443/', Fixtures::challenge('rsa'));
        self::assertSame(self::PSEUDONYM, $result->pseudonym);
    }

    #[DataProvider('keyTypes')]
    public function testOtherOriginFails(string $keyType): void
    {
        $this->expectFailure(VerificationException::ORIGIN_MISMATCH, $this->verifier($keyType), Fixtures::authResponse($keyType), 'https://andere.voorbeeld.be', Fixtures::challenge($keyType));
    }

    #[DataProvider('keyTypes')]
    public function testOriginIsRebuiltNotTrusted(string $keyType): void
    {
        // Zelfs als de client de herkomst aanpast, gaat de handtekening over de echte herkomst.
        $response = Fixtures::authResponse($keyType);
        $response['origin'] = 'https://andere.voorbeeld.be';
        $this->expectFailure(VerificationException::SIGNATURE_INVALID, $this->verifier($keyType), $response, 'https://andere.voorbeeld.be', Fixtures::challenge($keyType));

        unset($response['origin']);
        $this->expectFailure(VerificationException::SIGNATURE_INVALID, $this->verifier($keyType), $response, 'https://andere.voorbeeld.be', Fixtures::challenge($keyType));
    }

    #[DataProvider('keyTypes')]
    public function testOtherChallengeFails(string $keyType): void
    {
        $other = 'AndereUitdaging_1234567890abcdef';
        $this->expectFailure(VerificationException::CHALLENGE_MISMATCH, $this->verifier($keyType), Fixtures::authResponse($keyType), self::ORIGIN, $other);

        $response = Fixtures::authResponse($keyType);
        $response['challenge'] = $other;
        $this->expectFailure(VerificationException::SIGNATURE_INVALID, $this->verifier($keyType), $response, self::ORIGIN, $other);
    }

    #[DataProvider('keyTypes')]
    public function testModifiedSignatureFails(string $keyType): void
    {
        $response = Fixtures::authResponse($keyType);
        $sig = base64_decode($response['signature']);
        $sig[10] = chr(ord($sig[10]) ^ 0x01);
        $response['signature'] = base64_encode($sig);
        $this->expectFailure(VerificationException::SIGNATURE_INVALID, $this->verifier($keyType), $response, self::ORIGIN, Fixtures::challenge($keyType));
    }

    #[DataProvider('keyTypes')]
    public function testModifiedTimeFails(string $keyType): void
    {
        $response = Fixtures::authResponse($keyType);
        $response['time'] = (new \DateTimeImmutable($response['time']))->modify('+1 second')->format('Y-m-d\TH:i:s\Z');
        $this->expectFailure(VerificationException::SIGNATURE_INVALID, $this->verifier($keyType), $response, self::ORIGIN, Fixtures::challenge($keyType));
    }

    public function testEcSignatureDerIsUsedWhenRawSignatureIsMissing(): void
    {
        $response = Fixtures::authResponse('ec');
        unset($response['signature']);
        $result = $this->verifier('ec')->verify($response, self::ORIGIN, Fixtures::challenge('ec'));
        self::assertSame(self::PSEUDONYM, $result->pseudonym);
    }

    #[DataProvider('keyTypes')]
    public function testRootOnlyInChainIsNotTrusted(string $keyType): void
    {
        // De test-root zit in `chain`, maar niet in de vertrouwde lijst (enkel Belgium Root CA3/CA4).
        $verifier = new Verifier(TrustStore::belgium(), new NullChecker(), Fixtures::clock($keyType));
        $this->expectFailure(VerificationException::CHAIN_UNTRUSTED, $verifier, Fixtures::authResponse($keyType), self::ORIGIN, Fixtures::challenge($keyType));
    }

    #[DataProvider('keyTypes')]
    public function testMissingIntermediateFails(string $keyType): void
    {
        $response = Fixtures::authResponse($keyType);
        $response['chain'] = [$response['chain'][0], $response['chain'][2]];
        $this->expectFailure(VerificationException::CHAIN_UNTRUSTED, $this->verifier($keyType), $response, self::ORIGIN, Fixtures::challenge($keyType));
    }

    public function testRootOfOtherKeyTypeIsNotTrusted(): void
    {
        $verifier = new Verifier(Fixtures::trustStore('ec'), new NullChecker(), Fixtures::clock('rsa'));
        $this->expectFailure(VerificationException::CHAIN_UNTRUSTED, $verifier, Fixtures::authResponse('rsa'), self::ORIGIN, Fixtures::challenge('rsa'));
    }

    public function testExtraRootCanBeAdded(): void
    {
        $verifier = new Verifier(TrustStore::belgium()->withRoot(Fixtures::card('rsa')['root']), new NullChecker(), Fixtures::clock('rsa'));
        self::assertSame(self::PSEUDONYM, $verifier->verify(Fixtures::authResponse('rsa'), self::ORIGIN, Fixtures::challenge('rsa'))->pseudonym);
    }

    #[DataProvider('keyTypes')]
    public function testExpiredTimeFails(string $keyType): void
    {
        $this->expectFailure(VerificationException::EXPIRED_TIME, $this->verifier($keyType, 301), Fixtures::authResponse($keyType), self::ORIGIN, Fixtures::challenge($keyType));
        $this->expectFailure(VerificationException::EXPIRED_TIME, $this->verifier($keyType, -301), Fixtures::authResponse($keyType), self::ORIGIN, Fixtures::challenge($keyType));
        $this->expectFailure(VerificationException::EXPIRED_TIME, $this->verifier($keyType, 3600)->withMaxClockSkew(60), Fixtures::authResponse($keyType), self::ORIGIN, Fixtures::challenge($keyType));
    }

    #[DataProvider('keyTypes')]
    public function testSignatureCertificateIsRefused(string $keyType): void
    {
        // Het certificaat uit de CMS-handtekening is het handtekeningcertificaat (enkel nonRepudiation).
        $card = Fixtures::card($keyType);
        $cms = (new CmsVerifier(Fixtures::trustStore($keyType), new NullChecker(), Fixtures::clock($keyType)))
            ->verify($card['cms']['signature'], base64_decode($card['cms']['content']));
        $response = Fixtures::authResponse($keyType);
        $response['certificate'] = $cms->signerCertificate->toPem();
        $this->expectFailure(VerificationException::WRONG_KEY_USAGE, $this->verifier($keyType), $response, self::ORIGIN, Fixtures::challenge($keyType));
    }

    #[DataProvider('keyTypes')]
    public function testMalformedResponsesFail(string $keyType): void
    {
        $base = Fixtures::authResponse($keyType);
        foreach (['certificate', 'time'] as $field) {
            $response = $base;
            unset($response[$field]);
            $this->expectFailure(VerificationException::MALFORMED, $this->verifier($keyType), $response, self::ORIGIN, Fixtures::challenge($keyType));
        }
        $response = $base;
        $response['time'] = '16/11/2026 10:29';
        $this->expectFailure(VerificationException::MALFORMED, $this->verifier($keyType), $response, self::ORIGIN, Fixtures::challenge($keyType));
        $response = $base;
        $response['signature'] = '***';
        unset($response['signatureDer']);
        $this->expectFailure(VerificationException::MALFORMED, $this->verifier($keyType), $response, self::ORIGIN, Fixtures::challenge($keyType));
        $response = $base;
        $response['certificate'] = 'geen certificaat';
        $this->expectFailure(VerificationException::MALFORMED, $this->verifier($keyType), $response, self::ORIGIN, Fixtures::challenge($keyType));
    }

    public function testInvalidExpectedValuesAreProgrammingErrors(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->verifier('rsa')->verify(Fixtures::authResponse('rsa'), 'http://login.voorbeeld.be', Fixtures::challenge('rsa'));
    }

    public function testShortExpectedChallengeIsRefused(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->verifier('rsa')->verify(Fixtures::authResponse('rsa'), self::ORIGIN, 'kort');
    }
}
