<?php declare(strict_types=1);

namespace Invariance\NoiseProtocol\HashFunction;

final class Sha256 implements HashFunction
{
    public function getHashLen(): int
    {
        return 32;
    }

    public function hash(string $input): string
    {
        return hash($this->__toString(), $input, true);
    }

    public function __toString(): string
    {
        return 'SHA256';
    }
}