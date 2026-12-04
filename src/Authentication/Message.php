<?php

declare(strict_types=1);

namespace HansDeBoeck\Eidtail\Authentication;

/**
 * De exacte bytes die de kaart ondertekent bij "aanmelden met eID":
 *
 *   eidtail-auth-v1
 *   origin: https://login.voorbeeld.be
 *   challenge: <uitdaging>
 *   time: 2026-11-16T10:20:00Z
 *
 * UTF-8, regels gescheiden door \n, zonder afsluitende \n.
 */
final class Message
{
    public const VERSION = 'eidtail-auth-v1';
    public const TIME_PATTERN = '/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/';

    public static function build(string $origin, string $challenge, string $time): string
    {
        return self::VERSION . "\norigin: " . $origin . "\nchallenge: " . $challenge . "\ntime: " . $time;
    }
}
