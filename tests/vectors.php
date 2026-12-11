<?php declare(strict_types=1);

use Invariance\NoiseProtocol\CipherFunction\AesGcm;
use Invariance\NoiseProtocol\CipherFunction\ChaChaPoly;
use Invariance\NoiseProtocol\DhFunction\Curve25519;
use Invariance\NoiseProtocol\HashFunction\Sha256;
use Invariance\NoiseProtocol\HashFunction\Sha512;
use Invariance\NoiseProtocol\Internal\HandshakeState;
use Invariance\NoiseProtocol\KeyPair;
use Invariance\NoiseProtocol\Language\HandshakePattern;
use Invariance\NoiseProtocol\ProtocolConfig;
use Invariance\NoiseProtocol\ProtocolSuite;

require __DIR__ . '/../vendor/autoload.php';

function binary(?string $hex): ?string
{
    return $hex === null ? null : hex2bin($hex);
}

function keyPair(?string $hex): ?KeyPair
{
    $secret = binary($hex);

    return $secret === null ? null : new KeyPair($secret, sodium_crypto_scalarmult_base($secret));
}

function checkSame(string $expected, string $actual, string $context): void
{
    if ($expected !== $actual) {
        throw new RuntimeException("Mismatch in $context");
    }
}

if ($argc !== 2) {
    fwrite(STDERR, "Usage: php tests/vectors.php path/to/vectors.json\n");
    exit(1);
}

$corpus = json_decode(file_get_contents($argv[1]), true, 512, JSON_THROW_ON_ERROR);
$count = 0;
foreach ($corpus['vectors'] as $vector) {
    $name = $vector['protocol_name'] ?? $vector['name'];
    if (!preg_match('/^Noise_([A-Z]+(?:fallback)?)(\+?(?:psk[0-3]\+?)*)_25519_(AESGCM|ChaChaPoly)_(SHA256|SHA512)$/D', $name, $parts)) {
        continue;
    }
    [, $pattern, $modifier, $cipher, $hash] = $parts;
    preg_match_all('/psk([0-3])/', $modifier, $pskPositions);
    if ($cipher === 'AESGCM' && !sodium_crypto_aead_aes256gcm_is_available()) {
        continue;
    }
    $suite = new ProtocolSuite(
        $cipher === 'AESGCM' ? new AesGcm() : new ChaChaPoly(),
        $hash === 'SHA256' ? new Sha256() : new Sha512(),
        new Curve25519()
    );

    $fallback = $pattern === HandshakePattern::XX_FALLBACK;
    $fallbackKey = $fallback ? keyPair($vector['init_ephemeral'])->getPublicKey() : null;
    $peers = [];
    foreach (['init', 'resp'] as $role) {
        $psks = array_combine($pskPositions[1], array_map('hex2bin', $vector[$role . '_psks'] ?? []));
        $config = new ProtocolConfig(
            $suite,
            $pattern,
            $role === ($fallback ? 'resp' : 'init'),
            s: keyPair($vector[$role . '_static'] ?? null),
            e: keyPair($vector[$role . '_ephemeral'] ?? null),
            rs: $fallback ? null : binary($vector[$role . '_remote_static'] ?? null),
            re: $role === 'resp' ? $fallbackKey : null,
            prologue: binary($vector[$role . '_prologue'] ?? ''),
            presharedKeys: $psks
        );
        checkSame($name, $config->getProtocolName(), "protocol name $name");
        $peers[] = new HandshakeState($config);
    }

    $messages = $vector['messages'];
    if ($fallback) {
        $peers = array_reverse($peers);
        // The first Noise-C vector message is the unsuccessful IK attempt.
        $messages = array_slice($messages, 1);
    }

    $handshakeMessages = count(HandshakePattern::instantiate($pattern)->messagePatterns());
    $transport = [];
    foreach ($messages as $index => $message) {
        $sender = $handshakeMessages === 1 ? 0 : $index % 2;
        $receiver = 1 - $sender;
        $payload = binary($message['payload']);
        $context = "$name message " . ($index + 1);
        if ($index < $handshakeMessages) {
            $written = $peers[$sender]->writeMessage($payload);
            $ciphertext = $written->getData();
            $read = $peers[$receiver]->readMessage($ciphertext);
            $plaintext = $read->getData();
            if ($index + 1 === $handshakeMessages) {
                $transport[$sender] = [$written->getCS1(), $written->getCS2()];
                $transport[$receiver] = [$read->getCS1(), $read->getCS2()];
            }
        } else {
            $ciphertext = $transport[$sender][$sender]->encryptWithAd($payload);
            $plaintext = $transport[$receiver][$sender]->decryptWithAd($ciphertext);
        }

        checkSame($message['ciphertext'], bin2hex($ciphertext), "$context ciphertext");
        checkSame($payload, $plaintext, "$context plaintext");
    }

    if (isset($vector['handshake_hash'])) {
        foreach ($peers as $peer) {
            checkSame($vector['handshake_hash'], bin2hex($peer->getHandshakeHash()), "$name handshake hash");
        }
    }
    ++$count;
}

if ($count === 0) {
    throw new RuntimeException('No supported Noise test vectors found.');
}
echo "$count Noise test vectors passed.\n";
