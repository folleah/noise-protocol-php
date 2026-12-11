<?php declare(strict_types=1);

namespace Invariance\NoiseProtocol;

use Invariance\NoiseProtocol\Exception\NoiseProtocolException;
use Invariance\NoiseProtocol\Language\HandshakePattern;
use Invariance\NoiseProtocol\Language\PatternModifier;

final class ProtocolConfig
{
    public const MAX_MESSAGE_LENGTH = 65535;

    private ProtocolSuite $suite;

    private string $handshakePattern;

    private bool $initiator;

    private string $prologue;

    private KeyPair|null $s;

    private KeyPair|null $e;

    private string|null $rs;

    private string|null $re;

    private int $psks;

    /** @var array<int, string> */
    private array $presharedKeys;

    public function __construct(
        ProtocolSuite $suite,
        string        $handshakePattern,
        bool          $initiator,
        ?KeyPair      $s = null,
        ?KeyPair      $e = null,
        ?string       $rs = null,
        ?string       $re = null,
        string        $prologue = '',
        int           $psks = PatternModifier::NONE,
        array         $presharedKeys = []
    )
    {
        $this->suite = $suite;
        $this->handshakePattern = $handshakePattern;
        $this->initiator = $initiator;
        $this->prologue = $prologue;
        $this->s = $s;
        $this->e = $e;
        $this->rs = $rs;
        $this->re = $re;
        if (($psks & PatternModifier::FALLBACK) !== 0 && $handshakePattern === HandshakePattern::XX) {
            $this->handshakePattern = HandshakePattern::XX_FALLBACK;
        }
        $fallback = $this->handshakePattern === HandshakePattern::XX_FALLBACK ? PatternModifier::FALLBACK : 0;
        $modifiers = PatternModifier::NONE;
        foreach ($presharedKeys as $position => $key) {
            if (!is_int($position) || $position < 0 || $position > 3 || !is_string($key) || strlen($key) !== 32) {
                throw new NoiseProtocolException('Expected 32-byte pre-shared keys indexed by positions 0 through 3.');
            }
            $modifiers |= PatternModifier::PSK0 << $position;
        }
        $requestedPsks = $psks & ~PatternModifier::FALLBACK;
        if ((($psks & PatternModifier::FALLBACK) !== 0 && $fallback === 0)
            || ($requestedPsks !== 0 && $requestedPsks !== $modifiers)
        ) {
            throw new NoiseProtocolException('Unsupported pattern modifier or mismatched pre-shared key positions.');
        }
        ksort($presharedKeys);
        $this->presharedKeys = $presharedKeys;
        $this->psks = $modifiers | $fallback;
    }

    public function getSuite(): ProtocolSuite
    {
        return $this->suite;
    }

    public function getHandshakePattern(): string
    {
        return $this->handshakePattern;
    }

    public function isInitiator(): bool
    {
        return $this->initiator;
    }

    public function getPrologue(): string
    {
        return $this->prologue;
    }

    public function getS(): ?KeyPair
    {
        return $this->s;
    }

    public function getE(): ?KeyPair
    {
        return $this->e;
    }

    public function getRs(): ?string
    {
        return $this->rs;
    }

    public function getRe(): ?string
    {
        return $this->re;
    }

    public function getPsks(): int
    {
        return $this->psks;
    }

    /** @return array<int, string> */
    public function getPresharedKeys(): array
    {
        return $this->presharedKeys;
    }

    public function getProtocolName(): string
    {
        $patternName = $this->handshakePattern;
        $pskNames = array_map(
            static fn (int $position): string => 'psk' . $position,
            array_keys($this->presharedKeys)
        );
        if ($pskNames !== []) {
            $patternName .= ($this->psks & PatternModifier::FALLBACK) !== 0 ? '+' : '';
            $patternName .= implode('+', $pskNames);
        }

        return sprintf(
            'Noise_%s_%s_%s_%s',
            $patternName,
            (string)$this->suite->getDhFunction(),
            (string)$this->suite->getCipherFunction(),
            (string)$this->suite->getHashFunction()
        );
    }
}