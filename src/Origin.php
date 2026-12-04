<?php

declare(strict_types=1);

namespace HansDeBoeck\Eidtail;

/**
 * Hulpfuncties voor de herkomst (origin) van een website, zoals de browser
 * die doorgeeft: schema, host en eventueel een poort, zonder pad.
 */
final class Origin
{
    /**
     * "https://Login.Voorbeeld.be:443/" -> "https://login.voorbeeld.be".
     *
     * Enkel https, en http op localhost (zoals de extensie).
     */
    public static function normalize(string $origin): string
    {
        $parts = parse_url(trim($origin));
        if (!is_array($parts) || !isset($parts['scheme'], $parts['host'])) {
            throw new \InvalidArgumentException(sprintf('"%s" is geen geldige herkomst; gebruik bv. https://login.voorbeeld.be', $origin));
        }
        if (isset($parts['user']) || isset($parts['pass']) || isset($parts['query']) || isset($parts['fragment']) || (isset($parts['path']) && $parts['path'] !== '/')) {
            throw new \InvalidArgumentException(sprintf('Een herkomst bevat enkel schema, host en poort, geen pad: "%s"', $origin));
        }
        $scheme = strtolower($parts['scheme']);
        $host = strtolower(rtrim($parts['host'], '.'));
        if ($scheme !== 'https' && !($scheme === 'http' && in_array($host, ['localhost', '127.0.0.1', '[::1]'], true))) {
            throw new \InvalidArgumentException('Enkel https-websites (en http op localhost) zijn toegelaten');
        }
        $port = $parts['port'] ?? null;
        $default = $scheme === 'https' ? 443 : 80;
        return $scheme . '://' . $host . ($port !== null && $port !== $default ? ':' . $port : '');
    }

    /** Enkel de host, in kleine letters, voor een https-herkomst. */
    public static function httpsHost(string $origin): string
    {
        $parts = parse_url(trim($origin));
        if (!is_array($parts) || strtolower($parts['scheme'] ?? '') !== 'https' || !isset($parts['host'])) {
            throw new \InvalidArgumentException('Een pseudoniem is enkel beschikbaar voor https-websites');
        }
        return strtolower(rtrim($parts['host'], '.'));
    }
}
