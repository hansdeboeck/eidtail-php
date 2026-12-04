<?php

declare(strict_types=1);

namespace HansDeBoeck\Eidtail;

/**
 * Een controle is mislukt. De boodschap is bedoeld voor logboeken en
 * ontwikkelaars; toon de gebruiker liefst een algemene melding en gebruik
 * getErrorCode() om in je code te beslissen wat er moet gebeuren.
 */
final class VerificationException extends \RuntimeException
{
    /** Het antwoord of de gegevens zijn onvolledig of hebben een ongeldig formaat. */
    public const MALFORMED = 'MALFORMED';
    /** De herkomst in het antwoord is niet de verwachte. */
    public const ORIGIN_MISMATCH = 'ORIGIN_MISMATCH';
    /** De uitdaging in het antwoord is niet de verwachte. */
    public const CHALLENGE_MISMATCH = 'CHALLENGE_MISMATCH';
    /** Het tijdstip valt buiten de toegelaten marge. */
    public const EXPIRED_TIME = 'EXPIRED_TIME';
    /** De handtekening klopt niet. */
    public const SIGNATURE_INVALID = 'SIGNATURE_INVALID';
    /** De keten leidt niet naar een vertrouwde root. */
    public const CHAIN_UNTRUSTED = 'CHAIN_UNTRUSTED';
    /** Een certificaat in de keten was verlopen op het moment van de controle. */
    public const CERTIFICATE_EXPIRED = 'CERTIFICATE_EXPIRED';
    /** Een certificaat in de keten was nog niet geldig op het moment van de controle. */
    public const CERTIFICATE_NOT_YET_VALID = 'CERTIFICATE_NOT_YET_VALID';
    /** Het certificaat is niet bedoeld voor dit gebruik (bv. het handtekeningcertificaat bij aanmelden). */
    public const WRONG_KEY_USAGE = 'WRONG_KEY_USAGE';
    /** Het certificaat is ingetrokken. */
    public const REVOKED = 'REVOKED';
    /** De OCSP-responder kent het certificaat niet. */
    public const REVOCATION_UNKNOWN = 'REVOCATION_UNKNOWN';
    /** De intrekkingscontrole kon niet uitgevoerd worden (netwerk, ongeldig antwoord, ...). */
    public const REVOCATION_FAILED = 'REVOCATION_FAILED';
    /** De berekende hash van de inhoud komt niet overeen (CMS messageDigest, foto, ...). */
    public const DIGEST_MISMATCH = 'DIGEST_MISMATCH';
    /** Het document bevat geen handtekening. */
    public const NO_SIGNATURE = 'NO_SIGNATURE';
    /** Een algoritme dat dit pakket niet ondersteunt. */
    public const UNSUPPORTED = 'UNSUPPORTED';

    public function __construct(
        private readonly string $errorCode,
        string $message,
        ?\Throwable $previous = null,
    ) {
        parent::__construct($message, 0, $previous);
    }

    /** Machineleesbare code, een van de constanten van deze klasse. */
    public function getErrorCode(): string
    {
        return $this->errorCode;
    }
}
