<?php

declare(strict_types=1);

namespace HansDeBoeck\Eidtail\Tests\Support;

/**
 * Start een echte `openssl ocsp`-responder op een vrije poort, met de test-CA
 * uit de fixtures als uitgever en ondertekenaar.
 */
final class OcspResponder
{
    /** @var resource|null */
    private $process = null;
    private string $dir;
    public readonly int $port;

    public static function isAvailable(): bool
    {
        if (!function_exists('proc_open')) {
            return false;
        }
        exec('openssl version 2>/dev/null', $out, $code);
        return $code === 0;
    }

    /**
     * @param string $status "V" (geldig), "R" (ingetrokken) of "" (niet in de index)
     */
    public function __construct(string $keyType, string $serialHex, string $status)
    {
        $card = Fixtures::card($keyType);
        $this->dir = sys_get_temp_dir() . '/eidtail-ocsp-' . bin2hex(random_bytes(6));
        mkdir($this->dir, 0700, true);
        file_put_contents($this->dir . '/ca.pem', $card['ca']);
        file_put_contents($this->dir . '/ca.key', $card['caKey']);
        $line = match ($status) {
            'V' => "V\t311115000000Z\t\t{$serialHex}\tunknown\t/C=BE/CN=Test\n",
            'R' => "R\t311115000000Z\t261116090000Z,keyCompromise\t{$serialHex}\tunknown\t/C=BE/CN=Test\n",
            default => '',
        };
        file_put_contents($this->dir . '/index.txt', $line);
        file_put_contents($this->dir . '/index.txt.attr', "unique_subject = no\n");

        $this->port = self::freePort();
        $cmd = [
            'openssl', 'ocsp',
            '-index', $this->dir . '/index.txt',
            '-CA', $this->dir . '/ca.pem',
            '-rsigner', $this->dir . '/ca.pem',
            '-rkey', $this->dir . '/ca.key',
            '-port', (string) $this->port,
            '-ndays', '1',
        ];
        $process = proc_open($cmd, [0 => ['pipe', 'r'], 1 => ['file', $this->dir . '/out.log', 'w'], 2 => ['file', $this->dir . '/err.log', 'w']], $pipes);
        if (!is_resource($process)) {
            throw new \RuntimeException('openssl ocsp kon niet gestart worden');
        }
        $this->process = $process;

        // Niet testen met een lege verbinding: openssl ocsp blijft daar op wachten.
        $deadline = microtime(true) + 10;
        while (microtime(true) < $deadline) {
            $log = (string) @file_get_contents($this->dir . '/out.log') . (string) @file_get_contents($this->dir . '/err.log');
            if (str_contains($log, 'waiting for OCSP client connections')) {
                return;
            }
            $status = proc_get_status($this->process);
            if (!$status['running']) {
                break;
            }
            usleep(50_000);
        }
        $this->stop();
        throw new \RuntimeException('De OCSP-responder start niet');
    }

    public function url(): string
    {
        return 'http://127.0.0.1:' . $this->port . '/';
    }

    public function stop(): void
    {
        if (is_resource($this->process)) {
            proc_terminate($this->process);
            proc_close($this->process);
        }
        $this->process = null;
        foreach (glob($this->dir . '/*') ?: [] as $file) {
            @unlink($file);
        }
        @rmdir($this->dir);
    }

    public function __destruct()
    {
        $this->stop();
    }

    private static function freePort(): int
    {
        $server = stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
        if ($server === false) {
            throw new \RuntimeException('Geen vrije poort gevonden: ' . $errstr);
        }
        $name = (string) stream_socket_get_name($server, false);
        fclose($server);
        return (int) substr($name, strrpos($name, ':') + 1);
    }
}
