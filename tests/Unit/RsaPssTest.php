<?php

declare(strict_types=1);

namespace HansDeBoeck\Eidtail\Tests\Unit;

use HansDeBoeck\Eidtail\Crypto\Signatures;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/** RSASSA-PSS tegen handtekeningen van de openssl-opdracht. */
final class RsaPssTest extends TestCase
{
    public static function variants(): iterable
    {
        yield 'sha256, zout 32' => ['sha256', '32', 2048];
        yield 'sha256, zout 0' => ['sha256', '0', 2048];
        yield 'sha512, zout max' => ['sha512', 'max', 3072];
        yield 'sha384, oneven sleutel' => ['sha384', '48', 2049];
    }

    #[DataProvider('variants')]
    public function testVerifiesOpensslSignatures(string $hash, string $saltLength, int $bits): void
    {
        if (trim((string) shell_exec('command -v openssl')) === '') {
            self::markTestSkipped('openssl ontbreekt');
        }
        $dir = sys_get_temp_dir() . '/eidtail-pss-' . bin2hex(random_bytes(4));
        mkdir($dir);
        try {
            $key = openssl_pkey_new(['private_key_bits' => $bits, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
            self::assertNotFalse($key);
            openssl_pkey_export($key, $pem);
            file_put_contents("$dir/key.pem", $pem);
            file_put_contents("$dir/data", 'Te ondertekenen inhoud');
            exec(sprintf('openssl dgst -%s -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:%s -sign %s -out %s %s 2>&1', $hash, $saltLength === 'max' ? '-2' : $saltLength, escapeshellarg("$dir/key.pem"), escapeshellarg("$dir/sig"), escapeshellarg("$dir/data")), $out, $code);
            self::assertSame(0, $code, implode("\n", $out));
            $public = openssl_pkey_get_public(openssl_pkey_get_details($key)['key']);
            $signature = (string) file_get_contents("$dir/sig");

            self::assertTrue(Signatures::verifyRsaPss('Te ondertekenen inhoud', $signature, $public, $hash));
            self::assertFalse(Signatures::verifyRsaPss('Andere inhoud', $signature, $public, $hash));
            $signature[10] = chr(ord($signature[10]) ^ 1);
            self::assertFalse(Signatures::verifyRsaPss('Te ondertekenen inhoud', $signature, $public, $hash));
        } finally {
            array_map('unlink', glob("$dir/*") ?: []);
            rmdir($dir);
        }
    }
}
