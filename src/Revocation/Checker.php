<?php

declare(strict_types=1);

namespace HansDeBoeck\Eidtail\Revocation;

use HansDeBoeck\Eidtail\Certificate\Certificate;
use HansDeBoeck\Eidtail\VerificationException;

/** Controleert of een certificaat ingetrokken is. */
interface Checker
{
    public const GOOD = 'good';
    public const UNCHECKED = 'unchecked';

    /**
     * @return string self::GOOD als het certificaat niet ingetrokken is, self::UNCHECKED als er niet gecontroleerd werd
     * @throws VerificationException met code REVOKED, REVOCATION_UNKNOWN of REVOCATION_FAILED
     */
    public function check(Certificate $certificate, Certificate $issuer): string;
}
