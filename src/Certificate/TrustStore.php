<?php

declare(strict_types=1);

namespace HansDeBoeck\Eidtail\Certificate;

/**
 * De certificaten die je vertrouwt.
 *
 * Standaard Belgium Root CA3, CA4 en CA6 (meegeleverd in resources/roots; CA6
 * is de EC-root voor kaarten met applet 1.8). Met TrustedLists komen de
 * gekwalificeerde CA's uit de EU Trusted List erbij.
 *
 * Een root moet zelfondertekend zijn. Een anker (withAnchors) mag ook een
 * tussenliggende CA zijn: de EU Trusted List vermeldt vaak de uitgevende CA in
 * plaats van de root. Een certificaat wordt herkend op zijn SHA-256-vingerafdruk.
 */
final class TrustStore
{
    /** @var array<string, Certificate> vingerafdruk -> certificaat */
    private array $roots = [];

    /** @param iterable<Certificate|string> $roots */
    public function __construct(iterable $roots = [])
    {
        foreach ($roots as $root) {
            $this->add($root);
        }
    }

    /** Belgium Root CA3, CA4 en CA6. */
    public static function belgium(): self
    {
        $dir = dirname(__DIR__, 2) . '/resources/roots';
        $roots = [];
        foreach (glob($dir . '/*.pem') ?: [] as $file) {
            foreach (Certificate::loadAllPem((string) file_get_contents($file)) as $cert) {
                $roots[] = $cert;
            }
        }
        return new self($roots);
    }

    /** Alle certificaten uit één PEM-bestand (ook bundels). */
    public static function fromPemFile(string $path): self
    {
        $pem = @file_get_contents($path);
        if ($pem === false) {
            throw new \InvalidArgumentException(sprintf('Het bestand %s kon niet gelezen worden', $path));
        }
        return new self(Certificate::loadAllPem($pem));
    }

    /** Een kopie met een extra root (PEM, base64 of DER). */
    public function withRoot(Certificate|string $root): self
    {
        $clone = clone $this;
        $clone->add($root);
        return $clone;
    }

    /** @param iterable<Certificate|string> $roots */
    public function withRoots(iterable $roots): self
    {
        $clone = clone $this;
        foreach ($roots as $root) {
            $clone->add($root);
        }
        return $clone;
    }

    /**
     * Een kopie met extra vertrouwde certificaten die geen root hoeven te zijn,
     * zoals de gekwalificeerde CA's uit een vertrouwenslijst. Gebruik dit enkel
     * voor certificaten uit een gecontroleerde bron.
     *
     * @param iterable<Certificate|string> $anchors
     */
    public function withAnchors(iterable $anchors): self
    {
        $clone = clone $this;
        foreach ($anchors as $anchor) {
            $clone->add($anchor, false);
        }
        return $clone;
    }

    public function contains(Certificate $cert): bool
    {
        return isset($this->roots[$cert->fingerprint()]);
    }

    /** @return list<Certificate> */
    public function roots(): array
    {
        return array_values($this->roots);
    }

    /** @return list<Certificate> vertrouwde certificaten waarvan de naam overeenkomt met de issuer van $cert */
    public function candidatesFor(Certificate $cert): array
    {
        return array_values(array_filter($this->roots, static fn (Certificate $r) => $r->subjectDer === $cert->issuerDer));
    }

    private function add(Certificate|string $root, bool $requireSelfSigned = true): void
    {
        $cert = $root instanceof Certificate ? $root : Certificate::load($root);
        if ($requireSelfSigned && !$cert->isSelfSigned()) {
            throw new \InvalidArgumentException(sprintf(
                'Het certificaat "%s" is niet zelfondertekend en kan geen vertrouwde root zijn',
                $cert->subjectValue('CN') ?? $cert->fingerprint(),
            ));
        }
        $this->roots[$cert->fingerprint()] = $cert;
    }
}
