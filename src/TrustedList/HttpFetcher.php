<?php

declare(strict_types=1);

namespace HansDeBoeck\Eidtail\TrustedList;

/**
 * HTTP GET met ext-curl, of met file_get_contents als curl er niet is.
 * Volgt hoogstens vijf omleidingen, enkel naar http of https.
 */
final class HttpFetcher implements Fetcher
{
    public function __construct(
        private readonly float $timeout = 30.0,
        private readonly int $maxBytes = 20 * 1024 * 1024,
    ) {
    }

    public function get(string $url): string
    {
        $scheme = strtolower((string) parse_url($url, PHP_URL_SCHEME));
        if ($scheme !== 'http' && $scheme !== 'https') {
            throw new \RuntimeException(sprintf('Ongeldige URL "%s"', $url));
        }
        return function_exists('curl_init') ? $this->withCurl($url) : $this->withStream($url);
    }

    private function withCurl(string $url): string
    {
        $ch = curl_init($url);
        if ($ch === false) {
            throw new \RuntimeException('curl kon niet gestart worden');
        }
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_FOLLOWLOCATION => true,
            CURLOPT_MAXREDIRS => 5,
            CURLOPT_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS,
            CURLOPT_REDIR_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS,
            CURLOPT_CONNECTTIMEOUT_MS => (int) ($this->timeout * 1000),
            CURLOPT_TIMEOUT_MS => (int) ($this->timeout * 1000),
            CURLOPT_MAXFILESIZE => $this->maxBytes,
            CURLOPT_USERAGENT => 'eidtail-server',
        ]);
        $body = curl_exec($ch);
        $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $error = curl_error($ch);
        if (!is_string($body) || $status !== 200) {
            throw new \RuntimeException(sprintf('%s antwoordde niet (HTTP %d) %s', $url, $status, $error));
        }
        return $body;
    }

    private function withStream(string $url): string
    {
        $context = stream_context_create(['http' => ['timeout' => $this->timeout, 'follow_location' => 1, 'max_redirects' => 5, 'user_agent' => 'eidtail-server', 'ignore_errors' => false]]);
        $body = @file_get_contents($url, false, $context, 0, $this->maxBytes);
        if (!is_string($body) || $body === '') {
            throw new \RuntimeException(sprintf('%s antwoordde niet', $url));
        }
        return $body;
    }
}
