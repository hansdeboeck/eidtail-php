<?php

declare(strict_types=1);

namespace HansDeBoeck\Eidtail\TrustedList;

use HansDeBoeck\Eidtail\Certificate\Certificate;
use HansDeBoeck\Eidtail\Crypto\Signatures;
use HansDeBoeck\Eidtail\VerificationException;

/**
 * Controleert de XML-handtekening (XMLDSig, enveloped, XAdES) van een
 * vertrouwenslijst, zoals ETSI TS 119 612 die voorschrijft.
 *
 * - De handtekening is een ds:Signature als kind van het root-element.
 * - Het certificaat in ds:KeyInfo moet een van de toegelaten certificaten zijn
 *   (vergeleken op vingerafdruk): wie mag ondertekenen, bepaalt de lijst die
 *   naar deze lijst verwijst, niet de lijst zelf.
 * - Elke ds:Reference klopt: URI="" is het document zonder de handtekening,
 *   "#id" een element met dat Id (bv. de XAdES SignedProperties).
 * - De handtekening over ds:SignedInfo klopt (RSA PKCS#1 v1.5 of ECDSA).
 */
final class XmlSignature
{
    private const DS = 'http://www.w3.org/2000/09/xmldsig#';
    private const ENVELOPED = 'http://www.w3.org/2000/09/xmldsig#enveloped-signature';
    private const C14N = [
        'http://www.w3.org/TR/2001/REC-xml-c14n-20010315' => [false, false],
        'http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments' => [false, true],
        'http://www.w3.org/2006/12/xml-c14n11' => [false, false],
        'http://www.w3.org/2001/10/xml-exc-c14n#' => [true, false],
        'http://www.w3.org/2001/10/xml-exc-c14n#WithComments' => [true, true],
    ];
    private const DIGESTS = [
        'http://www.w3.org/2000/09/xmldsig#sha1' => 'sha1',
        'http://www.w3.org/2001/04/xmlenc#sha256' => 'sha256',
        'http://www.w3.org/2001/04/xmldsig-more#sha384' => 'sha384',
        'http://www.w3.org/2001/04/xmlenc#sha512' => 'sha512',
    ];
    private const SIGNATURES = [
        'http://www.w3.org/2000/09/xmldsig#rsa-sha1' => ['rsa', 'sha1'],
        'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256' => ['rsa', 'sha256'],
        'http://www.w3.org/2001/04/xmldsig-more#rsa-sha384' => ['rsa', 'sha384'],
        'http://www.w3.org/2001/04/xmldsig-more#rsa-sha512' => ['rsa', 'sha512'],
        'http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1' => ['rsa-pss', 'sha256'],
        'http://www.w3.org/2007/05/xmldsig-more#sha384-rsa-MGF1' => ['rsa-pss', 'sha384'],
        'http://www.w3.org/2007/05/xmldsig-more#sha512-rsa-MGF1' => ['rsa-pss', 'sha512'],
        'http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256' => ['ec', 'sha256'],
        'http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384' => ['ec', 'sha384'],
        'http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512' => ['ec', 'sha512'],
    ];

    /**
     * @param list<Certificate> $allowed de certificaten die deze lijst mogen ondertekenen
     * @return Certificate het certificaat dat ondertekende
     * @throws VerificationException
     */
    public static function verify(\DOMDocument $doc, array $allowed): Certificate
    {
        $root = $doc->documentElement ?? throw new VerificationException(VerificationException::MALFORMED, 'Leeg XML-document');
        $signature = null;
        foreach ($root->childNodes as $child) {
            if ($child instanceof \DOMElement && $child->namespaceURI === self::DS && $child->localName === 'Signature') {
                $signature = $child;
            }
        }
        if ($signature === null) {
            throw new VerificationException(VerificationException::NO_SIGNATURE, 'De vertrouwenslijst is niet ondertekend');
        }

        $signedInfo = self::child($signature, 'SignedInfo');
        $signer = self::signer($signature, $allowed);

        foreach (self::children($signedInfo, 'Reference') as $reference) {
            self::checkReference($doc, $signature, $reference);
        }

        $c14n = self::algorithm(self::child($signedInfo, 'CanonicalizationMethod'));
        $canonical = self::canonicalize($signedInfo, $c14n, self::prefixList(self::child($signedInfo, 'CanonicalizationMethod')));
        $method = self::algorithm(self::child($signedInfo, 'SignatureMethod'));
        $alg = self::SIGNATURES[$method] ?? throw new VerificationException(VerificationException::UNSUPPORTED, sprintf('Het handtekeningalgoritme %s wordt niet ondersteund', $method));
        $keyType = $signer->keyType();
        if ($alg[0] === 'rsa-pss' ? !in_array($keyType, ['rsa', 'rsa-pss'], true) : $alg[0] !== $keyType) {
            throw new VerificationException(VerificationException::SIGNATURE_INVALID, 'Het handtekeningalgoritme past niet bij de sleutel van de ondertekenaar');
        }
        $value = base64_decode((string) preg_replace('/\s+/', '', self::child($signature, 'SignatureValue')->textContent), true);
        if ($value === false) {
            throw new VerificationException(VerificationException::MALFORMED, 'SignatureValue is geen geldige base64');
        }
        if ($alg[0] === 'ec' && !Signatures::isEcdsaDer($value)) {
            $value = Signatures::ecdsaRawToDer($value);
        }
        $valid = $alg[0] === 'rsa-pss'
            ? Signatures::verifyRsaPss($canonical, $value, $signer->rsaPublicKey(), $alg[1])
            : Signatures::verify($canonical, $value, $signer->publicKey(), $alg[1]);
        if (!$valid) {
            throw new VerificationException(VerificationException::SIGNATURE_INVALID, 'De handtekening over SignedInfo klopt niet');
        }
        return $signer;
    }

    /** @param list<Certificate> $allowed */
    private static function signer(\DOMElement $signature, array $allowed): Certificate
    {
        $fingerprints = [];
        foreach ($allowed as $cert) {
            $fingerprints[$cert->fingerprint()] = $cert;
        }
        $keyInfo = self::child($signature, 'KeyInfo');
        foreach ($keyInfo->getElementsByTagNameNS(self::DS, 'X509Certificate') as $node) {
            $cert = Certificate::load((string) preg_replace('/\s+/', '', $node->textContent));
            if (isset($fingerprints[$cert->fingerprint()])) {
                return $fingerprints[$cert->fingerprint()];
            }
        }
        throw new VerificationException(VerificationException::CHAIN_UNTRUSTED, 'De vertrouwenslijst is ondertekend met een certificaat dat niet toegelaten is');
    }

    private static function checkReference(\DOMDocument $doc, \DOMElement $signature, \DOMElement $reference): void
    {
        $uri = $reference->getAttribute('URI');
        $enveloped = false;
        $c14n = 'http://www.w3.org/TR/2001/REC-xml-c14n-20010315';
        $prefixes = null;
        $transforms = $reference->getElementsByTagNameNS(self::DS, 'Transform');
        foreach ($transforms as $transform) {
            $algorithm = $transform->getAttribute('Algorithm');
            if ($algorithm === self::ENVELOPED) {
                $enveloped = true;
            } elseif (isset(self::C14N[$algorithm])) {
                $c14n = $algorithm;
                $prefixes = self::prefixList($transform);
            } else {
                throw new VerificationException(VerificationException::UNSUPPORTED, sprintf('De transformatie %s wordt niet ondersteund', $algorithm));
            }
        }

        if ($uri === '') {
            if (!$enveloped) {
                throw new VerificationException(VerificationException::MALFORMED, 'Een verwijzing naar het hele document zonder enveloped-signature');
            }
            $copy = new \DOMDocument();
            $copy->preserveWhiteSpace = true;
            $copy->loadXML((string) $doc->saveXML(), LIBXML_NONET);
            $copyRoot = $copy->documentElement;
            foreach (iterator_to_array($copyRoot->childNodes) as $child) {
                if ($child instanceof \DOMElement && $child->namespaceURI === self::DS && $child->localName === 'Signature') {
                    $copyRoot->removeChild($child);
                }
            }
            $data = self::canonicalize($copy, $c14n, $prefixes);
        } elseif (str_starts_with($uri, '#')) {
            $target = self::byId($doc, substr($uri, 1));
            if ($enveloped && $target->isSameNode($doc->documentElement)) {
                throw new VerificationException(VerificationException::UNSUPPORTED, 'Een enveloped-signature met een Id-verwijzing wordt niet ondersteund');
            }
            $data = self::canonicalize($target, $c14n, $prefixes);
        } else {
            throw new VerificationException(VerificationException::UNSUPPORTED, sprintf('De verwijzing %s wordt niet ondersteund', $uri));
        }

        $method = self::algorithm(self::child($reference, 'DigestMethod'));
        $hash = self::DIGESTS[$method] ?? throw new VerificationException(VerificationException::UNSUPPORTED, sprintf('Het hashalgoritme %s wordt niet ondersteund', $method));
        $expected = base64_decode((string) preg_replace('/\s+/', '', self::child($reference, 'DigestValue')->textContent), true);
        if ($expected === false || !hash_equals($expected, hash($hash, $data, true))) {
            throw new VerificationException(VerificationException::DIGEST_MISMATCH, sprintf('De inhoud van de vertrouwenslijst is gewijzigd (verwijzing "%s")', $uri));
        }
    }

    /** @param list<string>|null $prefixes */
    private static function canonicalize(\DOMNode $node, string $algorithm, ?array $prefixes): string
    {
        [$exclusive, $comments] = self::C14N[$algorithm] ?? throw new VerificationException(VerificationException::UNSUPPORTED, sprintf('De canonicalisatie %s wordt niet ondersteund', $algorithm));
        $result = $node->C14N($exclusive, $comments, null, $exclusive ? $prefixes : null);
        if ($result === false) {
            throw new VerificationException(VerificationException::MALFORMED, 'De XML kon niet gecanonicaliseerd worden');
        }
        return $result;
    }

    /** @return list<string>|null */
    private static function prefixList(\DOMElement $element): ?array
    {
        foreach ($element->childNodes as $child) {
            if ($child instanceof \DOMElement && $child->localName === 'InclusiveNamespaces') {
                $list = trim($child->getAttribute('PrefixList'));
                return $list === '' ? [] : (preg_split('/\s+/', $list) ?: []);
            }
        }
        return null;
    }

    private static function byId(\DOMDocument $doc, string $id): \DOMElement
    {
        $xpath = new \DOMXPath($doc);
        $found = $xpath->query(sprintf('//*[@Id=%1$s or @ID=%1$s or @id=%1$s]', self::xpathLiteral($id)));
        if ($found === false || $found->length !== 1 || !$found->item(0) instanceof \DOMElement) {
            throw new VerificationException(VerificationException::MALFORMED, sprintf('Het element met Id "%s" ontbreekt of komt meer dan eens voor', $id));
        }
        return $found->item(0);
    }

    private static function xpathLiteral(string $value): string
    {
        if (!str_contains($value, "'")) {
            return "'" . $value . "'";
        }
        return 'concat(\'' . str_replace("'", "', \"'\", '", $value) . '\')';
    }

    private static function algorithm(\DOMElement $element): string
    {
        return $element->getAttribute('Algorithm');
    }

    private static function child(\DOMElement $parent, string $name): \DOMElement
    {
        return self::children($parent, $name)[0] ?? throw new VerificationException(VerificationException::MALFORMED, sprintf('ds:%s ontbreekt in de handtekening', $name));
    }

    /** @return list<\DOMElement> */
    private static function children(\DOMElement $parent, string $name): array
    {
        $out = [];
        foreach ($parent->childNodes as $child) {
            if ($child instanceof \DOMElement && $child->namespaceURI === self::DS && $child->localName === $name) {
                $out[] = $child;
            }
        }
        return $out;
    }
}
