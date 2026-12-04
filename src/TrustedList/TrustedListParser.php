<?php

declare(strict_types=1);

namespace HansDeBoeck\Eidtail\TrustedList;

use HansDeBoeck\Eidtail\Certificate\Certificate;
use HansDeBoeck\Eidtail\VerificationException;

/**
 * Leest de inhoud van een vertrouwenslijst (ETSI TS 119 612): de verwijzingen
 * naar de nationale lijsten in de Europese lijst van lijsten, en de
 * gekwalificeerde CA's (CA/QC, status granted) in een nationale lijst.
 */
final class TrustedListParser
{
    private const TSL = 'http://uri.etsi.org/02231/v2#';
    private const ADDITIONAL = 'http://uri.etsi.org/02231/v2/additionaltypes#';
    private const XML_MIME = 'application/vnd.etsi.tsl+xml';
    private const CA_QC = 'http://uri.etsi.org/TrstSvc/Svctype/CA/QC';
    private const GRANTED = 'http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/granted';

    public static function load(string $xml): \DOMDocument
    {
        $doc = new \DOMDocument();
        $doc->preserveWhiteSpace = true;
        $previous = libxml_use_internal_errors(true);
        try {
            if ($xml === '' || !$doc->loadXML($xml, LIBXML_NONET)) {
                throw new VerificationException(VerificationException::MALFORMED, 'De vertrouwenslijst is geen geldige XML');
            }
        } finally {
            libxml_clear_errors();
            libxml_use_internal_errors($previous);
        }
        if ($doc->doctype !== null) {
            throw new VerificationException(VerificationException::MALFORMED, 'Een vertrouwenslijst mag geen DOCTYPE hebben');
        }
        return $doc;
    }

    /**
     * De XML-lijsten waar de lijst van lijsten naar verwijst, per land, met de
     * certificaten die die lijst mogen ondertekenen. De verwijzing naar de
     * lijst van lijsten zelf staat onder 'EU'.
     *
     * @return array<string, array{url: string, signers: list<Certificate>}>
     */
    public static function pointers(\DOMDocument $lotl): array
    {
        $xpath = self::xpath($lotl);
        $out = [];
        foreach ($xpath->query('/t:TrustServiceStatusList/t:SchemeInformation/t:PointersToOtherTSL/t:OtherTSLPointer') ?: [] as $pointer) {
            $mime = trim((string) $xpath->evaluate('string(.//a:MimeType)', $pointer));
            $territory = strtoupper(trim((string) $xpath->evaluate('string(.//t:SchemeTerritory)', $pointer)));
            $url = trim((string) $xpath->evaluate('string(t:TSLLocation)', $pointer));
            if ($mime !== self::XML_MIME || $territory === '' || $url === '') {
                continue;
            }
            $signers = [];
            foreach ($xpath->query('.//t:ServiceDigitalIdentity/t:DigitalId/t:X509Certificate', $pointer) ?: [] as $node) {
                $signers[] = Certificate::load((string) preg_replace('/\s+/', '', $node->textContent));
            }
            $out[$territory] = ['url' => $url, 'signers' => $signers];
        }
        return $out;
    }

    /**
     * De gekwalificeerde CA's met status granted.
     *
     * @return list<array{certificate: Certificate, provider: string, service: string}>
     */
    public static function qualifiedCas(\DOMDocument $list): array
    {
        $xpath = self::xpath($list);
        $out = [];
        foreach ($xpath->query('//t:TrustServiceProvider') ?: [] as $provider) {
            $providerName = trim((string) $xpath->evaluate('string(t:TSPInformation/t:TSPName/t:Name[1])', $provider));
            foreach ($xpath->query('t:TSPServices/t:TSPService/t:ServiceInformation', $provider) ?: [] as $service) {
                if (trim((string) $xpath->evaluate('string(t:ServiceTypeIdentifier)', $service)) !== self::CA_QC
                    || trim((string) $xpath->evaluate('string(t:ServiceStatus)', $service)) !== self::GRANTED) {
                    continue;
                }
                $serviceName = trim((string) $xpath->evaluate('string(t:ServiceName/t:Name[1])', $service));
                foreach ($xpath->query('t:ServiceDigitalIdentity/t:DigitalId/t:X509Certificate', $service) ?: [] as $node) {
                    $out[] = [
                        'certificate' => Certificate::load((string) preg_replace('/\s+/', '', $node->textContent)),
                        'provider' => $providerName,
                        'service' => $serviceName,
                    ];
                }
            }
        }
        return $out;
    }

    /** @return array{territory: string, sequence: int, issued: ?string, nextUpdate: ?string} */
    public static function scheme(\DOMDocument $list): array
    {
        $xpath = self::xpath($list);
        $next = trim((string) $xpath->evaluate('string(/t:TrustServiceStatusList/t:SchemeInformation/t:NextUpdate/t:dateTime)'));
        $issued = trim((string) $xpath->evaluate('string(/t:TrustServiceStatusList/t:SchemeInformation/t:ListIssueDateTime)'));
        return [
            'territory' => strtoupper(trim((string) $xpath->evaluate('string(/t:TrustServiceStatusList/t:SchemeInformation/t:SchemeTerritory)'))),
            'sequence' => (int) $xpath->evaluate('string(/t:TrustServiceStatusList/t:SchemeInformation/t:TSLSequenceNumber)'),
            'issued' => $issued === '' ? null : $issued,
            'nextUpdate' => $next === '' ? null : $next,
        ];
    }

    private static function xpath(\DOMDocument $doc): \DOMXPath
    {
        $xpath = new \DOMXPath($doc);
        $xpath->registerNamespace('t', self::TSL);
        $xpath->registerNamespace('a', self::ADDITIONAL);
        return $xpath;
    }
}
