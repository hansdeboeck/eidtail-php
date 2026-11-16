<?php

declare(strict_types=1);

namespace Deboeck\Eidtail\Revocation;

use Deboeck\Eidtail\VerificationException;

/**
 * Minimale HTTP POST, met ext-curl als die er is en anders met
 * file_get_contents en een stream context.
 */
final class HttpClient
{
    public function __construct(
        private readonly float $timeout = 5.0,
        private readonly int $maxResponseBytes = 1024 * 1024,
        private readonly bool $useCurl = true,
    ) {
    }

    public function post(string $url, string $body, string $contentType, string $accept): string
    {
        $scheme = strtolower((string) parse_url($url, PHP_URL_SCHEME));
        if ($scheme !== 'http' && $scheme !== 'https') {
            throw new VerificationException(VerificationException::REVOCATION_FAILED, sprintf('Ongeldige OCSP-URL "%s"', $url));
        }
        return $this->useCurl && function_exists('curl_init') ? $this->withCurl($url, $body, $contentType, $accept) : $this->withStream($url, $body, $contentType, $accept);
    }

    private function withCurl(string $url, string $body, string $contentType, string $accept): string
    {
        $ch = curl_init($url);
        if ($ch === false) {
            throw new VerificationException(VerificationException::REVOCATION_FAILED, 'curl kon niet gestart worden');
        }
        curl_setopt_array($ch, [
            CURLOPT_POST => true,
            CURLOPT_POSTFIELDS => $body,
            CURLOPT_HTTPHEADER => ['Content-Type: ' . $contentType, 'Accept: ' . $accept],
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_CONNECTTIMEOUT_MS => (int) ($this->timeout * 1000),
            CURLOPT_TIMEOUT_MS => (int) ($this->timeout * 1000),
            CURLOPT_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS,
            CURLOPT_MAXFILESIZE => $this->maxResponseBytes,
        ]);
        $response = curl_exec($ch);
        $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $error = curl_error($ch);
        curl_close($ch);
        if (!is_string($response)) {
            throw new VerificationException(VerificationException::REVOCATION_FAILED, sprintf('De OCSP-responder %s is niet bereikbaar: %s', $url, $error));
        }
        if ($status !== 200) {
            throw new VerificationException(VerificationException::REVOCATION_FAILED, sprintf('De OCSP-responder %s antwoordde met HTTP %d', $url, $status));
        }
        return $response;
    }

    private function withStream(string $url, string $body, string $contentType, string $accept): string
    {
        $context = stream_context_create([
            'http' => [
                'method' => 'POST',
                'header' => "Content-Type: {$contentType}\r\nAccept: {$accept}\r\nConnection: close\r\n",
                'content' => $body,
                'timeout' => $this->timeout,
                'ignore_errors' => true,
                'follow_location' => 0,
            ],
        ]);
        $response = @file_get_contents($url, false, $context, 0, $this->maxResponseBytes);
        $headers = function_exists('http_get_last_response_headers') ? (http_get_last_response_headers() ?? []) : ($http_response_header ?? []);
        if ($response === false) {
            throw new VerificationException(VerificationException::REVOCATION_FAILED, sprintf('De OCSP-responder %s is niet bereikbaar', $url));
        }
        $status = isset($headers[0]) && preg_match('#^HTTP/\S+\s+(\d{3})#', $headers[0], $m) ? (int) $m[1] : 0;
        if ($status !== 200) {
            throw new VerificationException(VerificationException::REVOCATION_FAILED, sprintf('De OCSP-responder %s antwoordde met HTTP %d', $url, $status));
        }
        return $response;
    }
}
