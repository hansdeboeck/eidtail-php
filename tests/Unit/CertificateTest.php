<?php

declare(strict_types=1);

namespace HansDeBoeck\Eidtail\Tests\Unit;

use HansDeBoeck\Eidtail\Asn1\Der;
use HansDeBoeck\Eidtail\Certificate\Certificate;
use HansDeBoeck\Eidtail\Certificate\ChainValidator;
use HansDeBoeck\Eidtail\Certificate\TrustStore;
use HansDeBoeck\Eidtail\Crypto\Signatures;
use HansDeBoeck\Eidtail\Tests\Support\Fixtures;
use HansDeBoeck\Eidtail\VerificationException;
use PHPUnit\Framework\TestCase;

final class CertificateTest extends TestCase
{
    public function testBelgianRootsAreLoaded(): void
    {
        $roots = TrustStore::belgium()->roots();
        $names = array_map(static fn (Certificate $c) => $c->subjectValue('CN'), $roots);
        sort($names);
        self::assertSame(['Belgium Root CA3', 'Belgium Root CA4', 'Belgium Root CA6'], $names);
        foreach ($roots as $root) {
            self::assertTrue($root->isSelfSigned());
            self::assertTrue($root->isCa());
        }
    }

    public function testNonSelfSignedRootIsRefused(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        new TrustStore([Fixtures::card('rsa')['ca']]);
    }

    public function testCertificateFields(): void
    {
        $leaf = Certificate::load(Fixtures::authResponse('rsa')['certificate']);
        self::assertSame('Alice Specimen (Authentication)', $leaf->subjectValue('CN'));
        self::assertSame('90010128530', $leaf->subjectValue('serialNumber'));
        self::assertSame('BE', $leaf->subjectValue('C'));
        self::assertSame([Certificate::KU_DIGITAL_SIGNATURE], $leaf->keyUsage());
        self::assertFalse($leaf->isCa());
        self::assertSame('rsa', $leaf->keyType());
        self::assertSame(hash('sha256', $leaf->der), $leaf->fingerprint());
        self::assertSame($leaf->der, Certificate::load($leaf->der)->der);
        self::assertSame($leaf->der, Certificate::load(base64_encode($leaf->der))->der);
        $x = openssl_x509_parse($leaf->toPem());
        self::assertSame(strtoupper($x['serialNumberHex']), ltrim($leaf->serialHex(), '0') === '' ? '0' : $leaf->serialHex());
    }

    public function testChainIsCheckedAtTheGivenTime(): void
    {
        $r = Fixtures::authResponse('ec');
        $leaf = Certificate::load($r['certificate']);
        $pool = array_map([Certificate::class, 'load'], $r['chain']);
        $validator = new ChainValidator(Fixtures::trustStore('ec'));

        self::assertCount(3, $validator->validate($leaf, $pool, new \DateTimeImmutable($r['time'])));
        try {
            $validator->validate($leaf, $pool, new \DateTimeImmutable('2032-01-01T00:00:00Z'));
            self::fail('Verwachtte CERTIFICATE_EXPIRED');
        } catch (VerificationException $e) {
            self::assertSame(VerificationException::CERTIFICATE_EXPIRED, $e->getErrorCode());
        }
        try {
            $validator->validate($leaf, $pool, new \DateTimeImmutable('2020-01-01T00:00:00Z'));
            self::fail('Verwachtte CERTIFICATE_NOT_YET_VALID');
        } catch (VerificationException $e) {
            self::assertSame(VerificationException::CERTIFICATE_NOT_YET_VALID, $e->getErrorCode());
        }
    }

    public function testRootCannotBeTheLeaf(): void
    {
        $root = Certificate::load(Fixtures::card('rsa')['root']);
        $this->expectException(VerificationException::class);
        (new ChainValidator(Fixtures::trustStore('rsa')))->validate($root, [], new \DateTimeImmutable(Fixtures::authResponse('rsa')['time']));
    }

    public function testDerRoundTrip(): void
    {
        $der = Der::sequence(Der::oid('1.2.840.113549.1.1.11'), Der::integer("\x80\x01"), Der::octetString(str_repeat('a', 300)), Der::null());
        $node = Der::decode($der);
        self::assertSame('1.2.840.113549.1.1.11', $node->child(0)->asOid());
        self::assertSame("\x00\x80\x01", $node->child(1)->value);
        self::assertSame("\x80\x01", $node->child(1)->asIntegerBytes());
        self::assertSame(300, strlen($node->child(2)->value));
        self::assertSame(Der::NULL, $node->child(3)->tag);
        self::assertSame('2.5.29.15', Der::decode(Der::oid('2.5.29.15'))->asOid());
    }

    public function testEcdsaRawToDer(): void
    {
        $raw = "\x80" . str_repeat("\x01", 47) . "\x00\x00\x7f" . str_repeat("\x02", 45);
        $der = Signatures::ecdsaRawToDer($raw);
        $node = Der::decode($der);
        self::assertSame("\x00\x80" . str_repeat("\x01", 47), $node->child(0)->value);
        self::assertSame("\x7f" . str_repeat("\x02", 45), $node->child(1)->value);
        self::assertTrue(Signatures::isEcdsaDer($der));
        self::assertFalse(Signatures::isEcdsaDer($raw));
    }
}
