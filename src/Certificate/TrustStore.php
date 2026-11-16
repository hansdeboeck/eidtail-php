<?php

declare(strict_types=1);

namespace Deboeck\Eidtail\Certificate;

/**
 * De rootcertificaten die je vertrouwt.
 *
 * Standaard Belgium Root CA3 en CA4 (meegeleverd in resources/roots). De
 * nieuwere EC-root voor kaarten met applet 1.8 zit er niet bij: voeg die zelf
 * toe met withRoot() zodra je het certificaat van een betrouwbare bron hebt.
 *
 * Enkel zelfondertekende certificaten zijn toegelaten. Een certificaat wordt
 * herkend op zijn SHA-256-vingerafdruk.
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

    /** Belgium Root CA3 en CA4. */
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

    public function contains(Certificate $cert): bool
    {
        return isset($this->roots[$cert->fingerprint()]);
    }

    /** @return list<Certificate> */
    public function roots(): array
    {
        return array_values($this->roots);
    }

    /** @return list<Certificate> roots waarvan de naam overeenkomt met de issuer van $cert */
    public function candidatesFor(Certificate $cert): array
    {
        return array_values(array_filter($this->roots, static fn (Certificate $r) => $r->subjectDer === $cert->issuerDer));
    }

    private function add(Certificate|string $root): void
    {
        $cert = $root instanceof Certificate ? $root : Certificate::load($root);
        if (!$cert->isSelfSigned()) {
            throw new \InvalidArgumentException(sprintf(
                'Het certificaat "%s" is niet zelfondertekend en kan geen vertrouwde root zijn',
                $cert->subjectValue('CN') ?? $cert->fingerprint(),
            ));
        }
        $this->roots[$cert->fingerprint()] = $cert;
    }
}
