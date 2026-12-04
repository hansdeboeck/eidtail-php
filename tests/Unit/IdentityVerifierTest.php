<?php

declare(strict_types=1);

namespace HansDeBoeck\Eidtail\Tests\Unit;

use HansDeBoeck\Eidtail\Certificate\TrustStore;
use HansDeBoeck\Eidtail\Clock\FixedClock;
use HansDeBoeck\Eidtail\Identity\Dates;
use HansDeBoeck\Eidtail\Identity\Verifier;
use HansDeBoeck\Eidtail\Tests\Support\Fixtures;
use HansDeBoeck\Eidtail\VerificationException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class IdentityVerifierTest extends TestCase
{
    public static function keyTypes(): iterable
    {
        return Fixtures::keyTypes();
    }

    private function verifier(string $keyType, ?TrustStore $trust = null): Verifier
    {
        return new Verifier($trust ?? Fixtures::trustStore($keyType), Fixtures::clock($keyType));
    }

    /** @return array<string, string> */
    private function raw(string $keyType): array
    {
        return Fixtures::card($keyType)['identity']['raw'];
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
    public function testFieldsComeFromTheSignedFiles(string $keyType): void
    {
        $expected = Fixtures::card($keyType)['identity']['expected'];
        $id = $this->verifier($keyType)->verify($this->raw($keyType));

        self::assertSame($expected['surname'], $id->surname);
        self::assertSame($expected['firstNames'], $id->firstNames);
        self::assertSame($expected['nationalNumber'], $id->nationalNumber);
        self::assertSame($expected['dateOfBirth'], $id->dateOfBirth);
        self::assertSame($expected['zipCode'], $id->address?->zipCode);
        self::assertSame('Wetstraat 16', $id->address?->streetAndNumber);
        self::assertSame('Brussel', $id->address?->municipality);
        self::assertSame('F', $id->gender);
        self::assertSame('Belg', $id->nationality);
        self::assertSame('592000000123', $id->cardNumber);
        self::assertSame('2024-06-01', $id->validityBegin);
        self::assertSame('2034-06-01', $id->validityEnd);
        self::assertSame(1, $id->documentType);
        self::assertFalse($id->photoVerified);
    }

    public function testAcceptsTheWholeReadCardResult(): void
    {
        $id = $this->verifier('rsa')->verify(['person' => ['surname' => 'Vervalst'], 'raw' => $this->raw('rsa')]);
        self::assertSame('Specimen', $id->surname);
    }

    #[DataProvider('keyTypes')]
    public function testWithoutAddress(string $keyType): void
    {
        $raw = $this->raw($keyType);
        unset($raw['address'], $raw['addressSignature']);
        self::assertNull($this->verifier($keyType)->verify($raw)->address);
    }

    #[DataProvider('keyTypes')]
    public function testModifiedAddressFails(string $keyType): void
    {
        $raw = $this->raw($keyType);
        $address = base64_decode($raw['address']);
        $address = str_replace('1000', '9000', $address);
        $raw['address'] = base64_encode($address);
        $this->expectCode(VerificationException::SIGNATURE_INVALID, fn () => $this->verifier($keyType)->verify($raw));
    }

    #[DataProvider('keyTypes')]
    public function testModifiedIdentityFails(string $keyType): void
    {
        $raw = $this->raw($keyType);
        $raw['identity'] = base64_encode(str_replace('Specimen', 'Specimem', base64_decode($raw['identity'])));
        $this->expectCode(VerificationException::SIGNATURE_INVALID, fn () => $this->verifier($keyType)->verify($raw));
    }

    #[DataProvider('keyTypes')]
    public function testAddressFromAnotherIdentityFails(string $keyType): void
    {
        // Een adres hoort bij een identiteitshandtekening; die van de andere kaart past niet.
        $raw = $this->raw($keyType);
        $other = $this->raw($keyType === 'rsa' ? 'ec' : 'rsa');
        $raw['addressSignature'] = $other['addressSignature'];
        $this->expectCode(VerificationException::SIGNATURE_INVALID, fn () => $this->verifier($keyType)->verify($raw));
    }

    #[DataProvider('keyTypes')]
    public function testUntrustedRrnCertificateFails(string $keyType): void
    {
        $this->expectCode(VerificationException::CHAIN_UNTRUSTED, fn () => $this->verifier($keyType, TrustStore::belgium())->verify($this->raw($keyType)));
    }

    public function testExpiredRrnCertificateFails(): void
    {
        $verifier = new Verifier(Fixtures::trustStore('rsa'), new FixedClock('2035-01-01T00:00:00Z'));
        $this->expectCode(VerificationException::CERTIFICATE_EXPIRED, fn () => $verifier->verify($this->raw('rsa')));
    }

    public function testPhotoIsCheckedAgainstTheHashWhenPresent(): void
    {
        $raw = $this->raw('rsa');
        $raw['photo'] = base64_encode('geen echte foto');
        $this->expectCode(VerificationException::DIGEST_MISMATCH, fn () => $this->verifier('rsa')->verify($raw));
    }

    public function testPhotoFromTheWholeReadCardResultIsChecked(): void
    {
        $data = ['photo' => ['mimeType' => 'image/jpeg', 'base64' => base64_encode('andere foto')], 'raw' => $this->raw('ec')];
        $this->expectCode(VerificationException::DIGEST_MISMATCH, fn () => $this->verifier('ec')->verify($data));
    }

    public function testMissingFieldsAreMalformed(): void
    {
        $raw = $this->raw('rsa');
        unset($raw['identitySignature']);
        $this->expectCode(VerificationException::MALFORMED, fn () => $this->verifier('rsa')->verify($raw));
    }

    public function testBirthDates(): void
    {
        self::assertSame('1990-01-01', Dates::parseBirthDate('01 JAN 1990'));
        self::assertSame('1985-03-15', Dates::parseBirthDate('15 MAA 1985'));
        self::assertSame('1985-03-15', Dates::parseBirthDate('15.MÄR.1985'));
        self::assertSame('1985-02-05', Dates::parseBirthDate('5 FÉV 1985'));
        self::assertSame('1985-08-05', Dates::parseBirthDate('05 AOÛ 1985'));
        self::assertSame('1985-12-24', Dates::parseBirthDate('24 DEZ 1985'));
        self::assertSame('1985-10-01', Dates::parseBirthDate('01 OKT 1985'));
        self::assertSame('1985', Dates::parseBirthDate('1985'));
        self::assertNull(Dates::parseBirthDate('01 XYZ 1985'));
        self::assertSame('2020-02-01', Dates::parseCardDate('01.02.2020'));
    }
}
