<?php

declare(strict_types=1);

namespace HansDeBoeck\Eidtail\Tests\Unit;

use HansDeBoeck\Eidtail\Asn1\Der;
use HansDeBoeck\Eidtail\Authentication\Verifier;
use HansDeBoeck\Eidtail\Certificate\Certificate;
use HansDeBoeck\Eidtail\Revocation\HttpClient;
use HansDeBoeck\Eidtail\Revocation\OcspChecker;
use HansDeBoeck\Eidtail\Tests\Support\Fixtures;
use HansDeBoeck\Eidtail\Tests\Support\OcspResponder;
use HansDeBoeck\Eidtail\VerificationException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Tegen een echte `openssl ocsp`-responder. Wordt overgeslagen als openssl
 * niet beschikbaar is.
 */
final class OcspCheckerTest extends TestCase
{
    private const ORIGIN = 'https://login.voorbeeld.be';

    private ?OcspResponder $responder = null;

    protected function setUp(): void
    {
        if (!OcspResponder::isAvailable()) {
            self::markTestSkipped('openssl is niet beschikbaar; de OCSP-test wordt overgeslagen');
        }
    }

    protected function tearDown(): void
    {
        $this->responder?->stop();
        $this->responder = null;
    }

    public static function keyTypes(): iterable
    {
        return Fixtures::keyTypes();
    }

    private function leaf(string $keyType): Certificate
    {
        return Certificate::load(Fixtures::authResponse($keyType)['certificate']);
    }

    private function issuer(string $keyType): Certificate
    {
        return Certificate::load(Fixtures::card($keyType)['ca']);
    }

    private function start(string $keyType, string $status): OcspResponder
    {
        return $this->responder = new OcspResponder($keyType, $this->leaf($keyType)->serialHex(), $status);
    }

    /** De tijd van de responder is de echte tijd, dus de checker gebruikt de systeemklok. */
    private function verifier(string $keyType, OcspChecker $checker): Verifier
    {
        return new Verifier(Fixtures::trustStore($keyType), $checker, Fixtures::clock($keyType));
    }

    #[DataProvider('keyTypes')]
    public function testGoodCertificate(string $keyType): void
    {
        $responder = $this->start($keyType, 'V');
        $result = $this->verifier($keyType, new OcspChecker($responder->url()))
            ->verify(Fixtures::authResponse($keyType), self::ORIGIN, Fixtures::challenge($keyType));
        self::assertSame('good', $result->revocation);
    }

    #[DataProvider('keyTypes')]
    public function testRevokedCertificate(string $keyType): void
    {
        $responder = $this->start($keyType, 'R');
        try {
            $this->verifier($keyType, new OcspChecker($responder->url()))
                ->verify(Fixtures::authResponse($keyType), self::ORIGIN, Fixtures::challenge($keyType));
            self::fail('Een ingetrokken certificaat mag niet aanvaard worden');
        } catch (VerificationException $e) {
            self::assertSame(VerificationException::REVOKED, $e->getErrorCode(), $e->getMessage());
        }
    }

    public function testUnknownCertificate(): void
    {
        $responder = $this->start('rsa', '');
        try {
            (new OcspChecker($responder->url()))->check($this->leaf('rsa'), $this->issuer('rsa'));
            self::fail('Verwachtte REVOCATION_UNKNOWN');
        } catch (VerificationException $e) {
            self::assertSame(VerificationException::REVOCATION_UNKNOWN, $e->getErrorCode(), $e->getMessage());
        }
    }

    public function testWithoutCurl(): void
    {
        $responder = $this->start('ec', 'V');
        $checker = new OcspChecker($responder->url(), new HttpClient(useCurl: false));
        self::assertSame('good', $checker->check($this->leaf('ec'), $this->issuer('ec')));
    }

    public function testWithoutNonce(): void
    {
        $responder = $this->start('rsa', 'V');
        $checker = new OcspChecker($responder->url(), useNonce: false);
        self::assertSame('good', $checker->check($this->leaf('rsa'), $this->issuer('rsa')));
    }

    public function testResponseSignedByAnotherCaIsRefused(): void
    {
        // De responder ondertekent met de EC-test-CA; voor het RSA-certificaat is dat niet de uitgever.
        $responder = new OcspResponder('ec', $this->leaf('rsa')->serialHex(), 'V');
        $this->responder = $responder;
        try {
            (new OcspChecker($responder->url()))->check($this->leaf('rsa'), $this->issuer('rsa'));
            self::fail('Een antwoord van een andere CA mag niet aanvaard worden');
        } catch (VerificationException $e) {
            self::assertSame(VerificationException::REVOCATION_FAILED, $e->getErrorCode(), $e->getMessage());
        }
    }

    public function testUnreachableResponder(): void
    {
        $checker = new OcspChecker('http://127.0.0.1:1/', new HttpClient(timeout: 1.0));
        try {
            $checker->check($this->leaf('rsa'), $this->issuer('rsa'));
            self::fail('Verwachtte REVOCATION_FAILED');
        } catch (VerificationException $e) {
            self::assertSame(VerificationException::REVOCATION_FAILED, $e->getErrorCode());
        }
        $failOpen = new OcspChecker('http://127.0.0.1:1/', new HttpClient(timeout: 1.0), failOpen: true);
        self::assertSame('unchecked', $failOpen->check($this->leaf('rsa'), $this->issuer('rsa')));
    }

    public function testNoUrlWithoutAia(): void
    {
        try {
            (new OcspChecker())->check($this->leaf('rsa'), $this->issuer('rsa'));
            self::fail('Verwachtte REVOCATION_FAILED');
        } catch (VerificationException $e) {
            self::assertSame(VerificationException::REVOCATION_FAILED, $e->getErrorCode());
        }
    }

    public function testRequestStructure(): void
    {
        $leaf = $this->leaf('rsa');
        $issuer = $this->issuer('rsa');
        $request = (new OcspChecker('http://example.invalid/'))->buildRequest($leaf, $issuer);
        $certId = Der::decode($request)->child(0)->child(0)->child(0)->child(0);
        self::assertSame('1.3.14.3.2.26', $certId->child(0)->child(0)->asOid());
        self::assertSame(sha1($issuer->subjectDer, true), $certId->child(1)->value);
        self::assertSame(sha1($issuer->subjectPublicKey, true), $certId->child(2)->value);
        self::assertSame($leaf->serial, $certId->child(3)->asIntegerBytes());

        // Zelfde verzoek als openssl zou maken.
        $dir = sys_get_temp_dir() . '/eidtail-req-' . bin2hex(random_bytes(4));
        mkdir($dir);
        file_put_contents("$dir/leaf.pem", $leaf->toPem());
        file_put_contents("$dir/ca.pem", $issuer->toPem());
        exec(sprintf('openssl ocsp -issuer %s -cert %s -no_nonce -reqout %s 2>&1', escapeshellarg("$dir/ca.pem"), escapeshellarg("$dir/leaf.pem"), escapeshellarg("$dir/req.der")), $out, $code);
        $expected = (string) @file_get_contents("$dir/req.der");
        array_map('unlink', glob("$dir/*") ?: []);
        rmdir($dir);
        self::assertSame(0, $code, implode("\n", $out));
        self::assertSame(bin2hex($expected), bin2hex($request));
    }
}
