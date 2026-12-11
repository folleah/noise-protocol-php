<?php declare(strict_types=1);

use Invariance\NoiseProtocol\CipherFunction\ChaChaPoly;
use Invariance\NoiseProtocol\DhFunction\Curve25519;
use Invariance\NoiseProtocol\Exception\DecryptFailureException;
use Invariance\NoiseProtocol\Exception\NoiseProtocolException;
use Invariance\NoiseProtocol\HashFunction\Sha256;
use Invariance\NoiseProtocol\Internal\CipherState;
use Invariance\NoiseProtocol\Internal\HandshakeState;
use Invariance\NoiseProtocol\ProtocolConfig;
use Invariance\NoiseProtocol\ProtocolSuite;

require __DIR__ . '/../vendor/autoload.php';

function check(bool $condition, string $message): void
{
    if (!$condition) {
        throw new RuntimeException($message);
    }
}

function expectFailure(string $exception, callable $operation): void
{
    try {
        $operation();
    } catch (Throwable $failure) {
        if ($failure instanceof $exception) {
            return;
        }

        throw $failure;
    }

    throw new RuntimeException("Expected $exception");
}

$suite = new ProtocolSuite(new ChaChaPoly(), new Sha256(), new Curve25519());
$start = static fn (bool $initiator, array $keys = []): HandshakeState => new HandshakeState(
    new ProtocolConfig($suite, 'NN', $initiator, presharedKeys: $keys)
);
$initiator = $start(true);
$responder = $start(false);

expectFailure(NoiseProtocolException::class, fn () => $initiator->readMessage(''));
expectFailure(NoiseProtocolException::class, fn () => $responder->writeMessage());
expectFailure(NoiseProtocolException::class, fn () => $initiator->getHandshakeHash());
expectFailure(NoiseProtocolException::class, fn () => $initiator->writeMessage(str_repeat('x', 65504)));

$wire = $initiator->writeMessage(str_repeat('x', 65503))->getData();
check(strlen($wire) === 65535, 'Handshake max-length message includes the ephemeral key.');
check(strlen($responder->readMessage($wire)->getData()) === 65503, 'Max-length handshake payload failed.');

$truncated = $start(false);
expectFailure(NoiseProtocolException::class, fn () => $truncated->readMessage(substr($wire, 0, 31)));
expectFailure(NoiseProtocolException::class, fn () => $truncated->readMessage($wire));

$invalidDh = $start(false);
$invalidDh->readMessage(str_repeat("\0", 32));
expectFailure(NoiseProtocolException::class, fn () => $invalidDh->writeMessage());
expectFailure(NoiseProtocolException::class, fn () => $invalidDh->writeMessage());

expectFailure(NoiseProtocolException::class, fn () => $start(true, [3 => random_bytes(32)]));
expectFailure(NoiseProtocolException::class, fn () => $start(true, [0 => 'short']));
expectFailure(NoiseProtocolException::class, fn () => new HandshakeState(new ProtocolConfig($suite, 'NK', true)));

$keys = [2 => random_bytes(32), 0 => random_bytes(32), 1 => random_bytes(32)];
$initiator = $start(true, $keys);
$responder = $start(false, array_reverse($keys, true));
$wire = $initiator->writeMessage('one')->getData();
check($responder->readMessage($wire)->getData() === 'one', 'First multi-PSK message failed.');
$written = $responder->writeMessage('two');
check($initiator->readMessage($written->getData())->getData() === 'two', 'Second multi-PSK message failed.');
check($initiator->getHandshakeHash() === $responder->getHandshakeHash(), 'Multi-PSK hashes differ.');

$wrongKey = $start(false, [0 => random_bytes(32)] + $keys);
expectFailure(DecryptFailureException::class, fn () => $wrongKey->readMessage($wire));
expectFailure(NoiseProtocolException::class, fn () => $wrongKey->readMessage($wire));

$sender = new CipherState($suite);
$receiver = new CipherState($suite);
$key = random_bytes(32);
$sender->initializeKey($key);
$receiver->initializeKey($key);

$sender->setNonce(PHP_INT_MAX);
$receiver->setNonce(PHP_INT_MAX);
foreach (['before', 'after'] as $payload) {
    $ciphertext = $sender->encryptWithAd($payload);
    expectFailure(DecryptFailureException::class, fn () => $receiver->decryptWithAd($ciphertext, 'bad AD'));
    check($receiver->decryptWithAd($ciphertext) === $payload, 'Failed decrypt changed the nonce.');
}

$sender->reKey();
$newKey = substr(sodium_crypto_aead_chacha20poly1305_ietf_encrypt(
    str_repeat("\0", 32), '', str_repeat("\0", 4) . str_repeat("\xff", 8), $key
), 0, 32);
$expected = sodium_crypto_aead_chacha20poly1305_ietf_encrypt(
    'after rekey', '', str_repeat("\0", 4) . pack('P', PHP_INT_MIN + 1), $newKey
);
check($sender->encryptWithAd('after rekey') === $expected, 'Rekey derived an unexpected key or reset the nonce.');

expectFailure(NoiseProtocolException::class, fn () => $sender->encryptWithAd(str_repeat('x', 65520)));
$sender->setNonce(-2);
$sender->encryptWithAd('');
expectFailure(NoiseProtocolException::class, fn () => $sender->encryptWithAd(''));
$receiver->setNonce(-1);
expectFailure(NoiseProtocolException::class, fn () => $receiver->decryptWithAd($expected));

echo "Noise handshake and cipher state checks passed.\n";
