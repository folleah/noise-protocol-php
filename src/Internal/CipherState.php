<?php declare(strict_types=1);

namespace Invariance\NoiseProtocol\Internal;

use Invariance\NoiseProtocol\Exception\NoiseProtocolException;
use Invariance\NoiseProtocol\ProtocolConfig;
use Invariance\NoiseProtocol\ProtocolSuite;

final class CipherState
{
    public const TAG_LENGTH = 16;

    private int $n = 0;

    private ?string $k = null;

    private ProtocolSuite $suite;

    public function __construct(ProtocolSuite $suite)
    {
        $this->suite = $suite;
    }

    private function __clone()
    {
    }

    public function initializeKey(?string $key): void
    {
        if ($key !== null && strlen($key) !== 32) {
            throw new NoiseProtocolException('Noise cipher keys must be 32 bytes.');
        }
        $this->k = $key;
        $this->n = 0;
    }

    public function setNonce(int $nonce): void
    {
        $this->n = $nonce;
    }

    public function encryptWithAd(string $plainText, ?string $ad = null): string
    {
        $tagLength = $this->hasKey() ? self::TAG_LENGTH : 0;
        if (strlen($plainText) > ProtocolConfig::MAX_MESSAGE_LENGTH - $tagLength) {
            throw new NoiseProtocolException('Noise message exceeds the maximum length.');
        }
        if (!$this->hasKey()) {
            return $plainText;
        }

        $this->checkNonce();
        $result = $this->suite->getCipherFunction()->encrypt($this->k, $this->n, $ad ?? '', $plainText);
        $this->advanceNonce();

        return $result;
    }

    public function hasKey(): bool
    {
        return $this->k !== null;
    }

    public function decryptWithAd(string $cipherText, ?string $ad = null): string
    {
        if (strlen($cipherText) > ProtocolConfig::MAX_MESSAGE_LENGTH) {
            throw new NoiseProtocolException('Noise message exceeds the maximum length.');
        }
        if (!$this->hasKey()) {
            return $cipherText;
        }

        $this->checkNonce();
        $result = $this->suite->getCipherFunction()->decrypt($this->k, $this->n, $ad ?? '', $cipherText);
        $this->advanceNonce();

        return $result;
    }

    public function reKey(): void
    {
        if (!$this->hasKey()) {
            throw new NoiseProtocolException('Cannot rekey an unkeyed cipher state.');
        }
        $this->k = $this->suite->getCipherFunction()->reKey($this->k);
    }

    private function checkNonce(): void
    {
        if ($this->n === -1) {
            throw new NoiseProtocolException('Noise cipher nonce exhausted.');
        }
    }

    private function advanceNonce(): void
    {
        // PHP integers carry the unsigned nonce as a signed bit pattern.
        $this->n = $this->n === PHP_INT_MAX ? PHP_INT_MIN : $this->n + 1;
    }
}
