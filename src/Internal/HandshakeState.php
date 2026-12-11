<?php declare(strict_types=1);

namespace Invariance\NoiseProtocol\Internal;

use Invariance\NoiseProtocol\Exception\NoiseProtocolException;
use Invariance\NoiseProtocol\KeyPair;
use Invariance\NoiseProtocol\Language\HandshakePattern;
use Invariance\NoiseProtocol\Language\Token;
use Invariance\NoiseProtocol\ProtocolConfig;
use Invariance\NoiseProtocol\ProtocolResponse;
use Invariance\NoiseProtocol\ProtocolSuite;

final class HandshakeState
{
    private ?KeyPair $s;
    private ?KeyPair $e;
    private ?string $rs;
    private ?string $re;

    private bool $initiator;
    private bool $failed = false;
    private int $messageIndex = 0;
    private array $messagePatterns;
    private array $presharedKeys;
    private bool $pskMode;

    private ProtocolSuite $suite;
    private ?SymmetricState $symmetricState;
    private ?string $handshakeHash = null;

    public function __construct(ProtocolConfig $config)
    {
        $this->suite = $config->getSuite();
        $this->initiator = $config->isInitiator();
        $this->s = $config->getS();
        $this->e = $config->getE();
        $this->rs = $config->getRs();
        $this->re = $config->getRe();
        $this->presharedKeys = array_values($config->getPresharedKeys());
        $this->pskMode = $this->presharedKeys !== [];

        $pattern = HandshakePattern::instantiate($config->getHandshakePattern());
        $this->messagePatterns = array_map('iterator_to_array', $pattern->messagePatterns());
        foreach (array_keys($config->getPresharedKeys()) as $position) {
            if ($position > count($this->messagePatterns)) {
                throw new NoiseProtocolException('PSK position %d exceeds the number of handshake messages.', $position);
            }
            if ($position === 0) {
                array_unshift($this->messagePatterns[0], Token::PSK);
            } else {
                $this->messagePatterns[$position - 1][] = Token::PSK;
            }
        }

        $this->validateKeys($pattern);
        $this->symmetricState = new SymmetricState($this->suite, $config->getProtocolName());
        $this->symmetricState->mixHash($config->getPrologue());
        $this->mixPreMessage($pattern->initiator(), $this->initiator);
        $this->mixPreMessage($pattern->responder(), !$this->initiator);
    }

    private function __clone()
    {
    }

    private function validateKeys(HandshakePattern $pattern): void
    {
        $local = $this->initiator ? $pattern->initiator() : $pattern->responder();
        $remote = $this->initiator ? $pattern->responder() : $pattern->initiator();
        $localStaticRequired = $local->hasToken(Token::S);
        $sendsEphemeral = false;
        foreach ($pattern->messagePatterns() as $index => $message) {
            if (($index % 2 === 0) === $this->initiator) {
                $localStaticRequired = $localStaticRequired || $message->hasToken(Token::S);
                $sendsEphemeral = $sendsEphemeral || $message->hasToken(Token::E);
            }
        }

        if ($localStaticRequired !== ($this->s !== null)) {
            throw new NoiseProtocolException('Unexpected or missing local static key for this handshake pattern.');
        }
        if ($remote->hasToken(Token::S) !== ($this->rs !== null)) {
            throw new NoiseProtocolException('Unexpected or missing remote static key for this handshake pattern.');
        }
        if (($local->hasToken(Token::E) && $this->e === null)
            || (!$local->hasToken(Token::E) && !$sendsEphemeral && $this->e !== null)
            || $remote->hasToken(Token::E) !== ($this->re !== null)
        ) {
            throw new NoiseProtocolException('Unexpected or missing ephemeral key for this handshake pattern.');
        }

        $length = $this->suite->getDhFunction()->getLen();
        foreach ([$this->s, $this->e] as $keyPair) {
            if ($keyPair !== null
                && (strlen($keyPair->getPublicKey()) !== $length || strlen($keyPair->getSecretKey()) !== $length)
            ) {
                throw new NoiseProtocolException('Invalid local key pair length.');
            }
        }
        foreach ([$this->rs, $this->re] as $publicKey) {
            if ($publicKey !== null && strlen($publicKey) !== $length) {
                throw new NoiseProtocolException('Invalid remote public key length.');
            }
        }
    }

    private function mixPreMessage(iterable $tokens, bool $local): void
    {
        foreach ($tokens as $token) {
            $publicKey = match ($token) {
                Token::E => $local ? $this->e->getPublicKey() : $this->re,
                Token::S => $local ? $this->s->getPublicKey() : $this->rs,
            };
            if ($token === Token::E) {
                $this->mixEphemeral($publicKey);
            } else {
                $this->symmetricState->mixHash($publicKey);
            }
        }
    }

    public function writeMessage(?string $message = null): ProtocolResponse
    {
        $message ??= '';
        $tokens = $this->nextMessage(true);
        $this->checkWireLength(strlen($message) + $this->messageOverhead($tokens));

        $this->failed = true;
        $buffer = '';
        foreach ($tokens as $token) {
            switch ($token) {
                case Token::E:
                    $this->e ??= $this->suite->getDhFunction()->generateKeyPair();
                    $publicKey = $this->e->getPublicKey();
                    $buffer .= $publicKey;
                    $this->mixEphemeral($publicKey);
                    break;
                case Token::S:
                    $buffer .= $this->symmetricState->encryptAndHash($this->s->getPublicKey());
                    break;
                default:
                    $this->mixKeyToken($token);
                    break;
            }
        }

        return $this->finishMessage($buffer . $this->symmetricState->encryptAndHash($message));
    }

    public function readMessage(?string $message): ProtocolResponse
    {
        $message ??= '';
        $tokens = $this->nextMessage(false);
        $this->failed = true;
        $this->checkWireLength(strlen($message));
        if (strlen($message) < $this->messageOverhead($tokens)) {
            throw new NoiseProtocolException('Truncated Noise handshake message.');
        }

        $offset = 0;
        $keyLength = $this->suite->getDhFunction()->getLen();
        foreach ($tokens as $token) {
            switch ($token) {
                case Token::E:
                    $this->re = substr($message, $offset, $keyLength);
                    $offset += $keyLength;
                    $this->mixEphemeral($this->re);
                    break;
                case Token::S:
                    $length = $keyLength + $this->tagLength($this->symmetricState->getCipherState()->hasKey());
                    $this->rs = $this->symmetricState->decryptAndHash(substr($message, $offset, $length));
                    $offset += $length;
                    break;
                default:
                    $this->mixKeyToken($token);
                    break;
            }
        }

        return $this->finishMessage($this->symmetricState->decryptAndHash(substr($message, $offset)));
    }

    public function getHandshakeHash(): string
    {
        $this->requireCompleted();

        return $this->handshakeHash;
    }

    public function getRemoteStaticKey(): ?string
    {
        $this->requireCompleted();

        return $this->rs;
    }

    private function requireCompleted(): void
    {
        if ($this->failed || $this->messageIndex !== count($this->messagePatterns)) {
            throw new NoiseProtocolException('Noise handshake has not completed successfully.');
        }
    }

    private function nextMessage(bool $writing): array
    {
        if ($this->failed || !isset($this->messagePatterns[$this->messageIndex])) {
            throw new NoiseProtocolException('Noise handshake has already ended.');
        }
        $localTurn = ($this->messageIndex % 2 === 0) === $this->initiator;
        if ($localTurn !== $writing) {
            throw new NoiseProtocolException('Unexpected read or write for the current Noise handshake turn.');
        }

        return $this->messagePatterns[$this->messageIndex];
    }

    private function checkWireLength(int $length): void
    {
        if ($length > ProtocolConfig::MAX_MESSAGE_LENGTH) {
            throw new NoiseProtocolException('Noise message must be at most %d bytes.', ProtocolConfig::MAX_MESSAGE_LENGTH);
        }
    }

    private function messageOverhead(array $tokens): int
    {
        $keyed = $this->symmetricState->getCipherState()->hasKey();
        $keyLength = $this->suite->getDhFunction()->getLen();
        $overhead = 0;
        foreach ($tokens as $token) {
            if ($token === Token::E) {
                $overhead += $keyLength;
                $keyed = $keyed || $this->pskMode;
            } elseif ($token === Token::S) {
                $overhead += $keyLength + $this->tagLength($keyed);
            } else {
                $keyed = true;
            }
        }

        return $overhead + $this->tagLength($keyed);
    }

    private function tagLength(bool $keyed): int
    {
        return $keyed ? CipherState::TAG_LENGTH : 0;
    }

    private function mixEphemeral(string $publicKey): void
    {
        $this->symmetricState->mixHash($publicKey);
        if ($this->pskMode) {
            $this->symmetricState->mixKey($publicKey);
        }
    }

    private function mixKeyToken(string $token): void
    {
        if ($token === Token::PSK) {
            $this->symmetricState->mixKeyAndHash(array_shift($this->presharedKeys));
            return;
        }

        [$localKey, $remoteKey] = match ($token) {
            Token::EE => [$this->e, $this->re],
            Token::ES => $this->initiator ? [$this->e, $this->rs] : [$this->s, $this->re],
            Token::SE => $this->initiator ? [$this->s, $this->re] : [$this->e, $this->rs],
            Token::SS => [$this->s, $this->rs],
        };
        $this->symmetricState->mixKey($this->suite->getDhFunction()->dh($localKey, $remoteKey));
    }

    private function finishMessage(string $data): ProtocolResponse
    {
        ++$this->messageIndex;
        $count = count($this->messagePatterns);
        if ($this->messageIndex === $count) {
            [$first, $second] = $this->symmetricState->split();
            $response = new ProtocolResponse($data, $first, $count > 1 ? $second : null);
            $this->handshakeHash = $this->symmetricState->getHandshakeHash();
            $this->symmetricState = null;
            $this->s = $this->e = $this->re = null;
        } else {
            $response = new ProtocolResponse($data);
        }
        $this->failed = false;

        return $response;
    }
}
