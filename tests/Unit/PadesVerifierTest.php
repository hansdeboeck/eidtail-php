<?php

declare(strict_types=1);

namespace HansDeBoeck\Eidtail\Tests\Unit;

use HansDeBoeck\Eidtail\Pdf\PadesVerifier;
use HansDeBoeck\Eidtail\Revocation\NullChecker;
use HansDeBoeck\Eidtail\Tests\Support\Fixtures;
use HansDeBoeck\Eidtail\VerificationException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class PadesVerifierTest extends TestCase
{
    public static function keyTypes(): iterable
    {
        return Fixtures::keyTypes();
    }

    private function verifier(string $keyType): PadesVerifier
    {
        return new PadesVerifier(Fixtures::trustStore($keyType), new NullChecker(), Fixtures::clock($keyType));
    }

    private function pdf(string $keyType): string
    {
        return base64_decode(Fixtures::card($keyType)['pdf']);
    }

    #[DataProvider('keyTypes')]
    public function testValidPdf(string $keyType): void
    {
        $result = $this->verifier($keyType)->verify($this->pdf($keyType));

        self::assertTrue($result->valid());
        self::assertFalse($result->modifiedAfterSigning());
        self::assertCount(1, $result->signatures);
        $signature = $result->signatures[0];
        self::assertSame('ETSI.CAdES.detached', $signature->subFilter);
        self::assertTrue($signature->coversWholeFile);
        self::assertSame('Alice Specimen', $signature->name);
        self::assertSame('Test', $signature->reason);
        self::assertSame('Brussel', $signature->location);
        self::assertNotNull($signature->time);
        self::assertSame('Alice Specimen (Signature)', $signature->result?->signerName);
        self::assertTrue($signature->result?->nonRepudiation);
    }

    #[DataProvider('keyTypes')]
    public function testChangedContentIsRejected(string $keyType): void
    {
        $pdf = $this->pdf($keyType);
        $pos = strpos($pdf, '/Producer');
        self::assertNotFalse($pos);
        $pdf[$pos + 1] = 'p';

        $result = $this->verifier($keyType)->verify($pdf);

        self::assertFalse($result->valid());
        self::assertSame(VerificationException::DIGEST_MISMATCH, $result->signatures[0]->error?->getErrorCode());
    }

    #[DataProvider('keyTypes')]
    public function testAppendedBytesAreReported(string $keyType): void
    {
        $result = $this->verifier($keyType)->verify($this->pdf($keyType) . "\n% toegevoegd na het ondertekenen\n");

        self::assertTrue($result->signatures[0]->valid());
        self::assertFalse($result->signatures[0]->coversWholeFile);
        self::assertTrue($result->modifiedAfterSigning());
        self::assertFalse($result->valid());
    }

    #[DataProvider('keyTypes')]
    public function testUntrustedRoot(string $keyType): void
    {
        $other = $keyType === 'ec' ? 'rsa' : 'ec';
        $verifier = new PadesVerifier(Fixtures::trustStore($other), new NullChecker(), Fixtures::clock($keyType));

        $result = $verifier->verify($this->pdf($keyType));

        self::assertFalse($result->valid());
        self::assertSame(VerificationException::CHAIN_UNTRUSTED, $result->signatures[0]->error?->getErrorCode());
    }

    public function testPdfWithoutSignature(): void
    {
        try {
            $this->verifier('rsa')->verify("%PDF-1.7\n1 0 obj << /Type /Catalog >> endobj\n%%EOF\n");
            self::fail('Verwachtte NO_SIGNATURE');
        } catch (VerificationException $e) {
            self::assertSame(VerificationException::NO_SIGNATURE, $e->getErrorCode());
        }
    }
}
