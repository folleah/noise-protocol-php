<?php declare(strict_types=1);

namespace Invariance\NoiseProtocol\CipherFunction;

use Invariance\NoiseProtocol\ByteHelper;
use Invariance\NoiseProtocol\Exception\DecryptFailureException;
use Invariance\NoiseProtocol\Exception\NoiseProtocolException;

final class ChaChaPoly implements CipherFunction
{
    /**
     * @inheritDoc
     */
    public function encrypt(string $k, int $n, string $ad, string $plainText): string
    {
        $keyLength = strlen($k);
        if ($keyLength !== SODIUM_CRYPTO_AEAD_CHACHA20POLY1305_IETF_KEYBYTES) {
            throw new NoiseProtocolException('Key length must be %s bytes, %s bytes provided.', SODIUM_CRYPTO_AEAD_CHACHA20POLY1305_IETF_KEYBYTES, $keyLength);
        }

        return sodium_crypto_aead_chacha20poly1305_ietf_encrypt(
            $plainText,
            $ad,
            "\0\0\0\0" . ByteHelper::intAlloc($n, 8),
            $k
        );
    }

    /**
     * @inheritDoc
     */
    public function decrypt(string $k, int $n, string $ad, string $cipherText): string
    {
        $keyLength = strlen($k);
        if ($keyLength !== SODIUM_CRYPTO_AEAD_CHACHA20POLY1305_IETF_KEYBYTES) {
            throw new NoiseProtocolException('Key length must be %s bytes, %s bytes provided.', SODIUM_CRYPTO_AEAD_CHACHA20POLY1305_IETF_KEYBYTES, $keyLength);
        }

        $res = sodium_crypto_aead_chacha20poly1305_ietf_decrypt(
            $cipherText,
            $ad,
            "\0\0\0\0" . ByteHelper::intAlloc($n, 8),
            $k
        );

        if ($res === false) {
            throw new DecryptFailureException();
        }

        return $res;
    }

    /**
     * @inheritDoc
     */
    public function reKey(string $k): string
    {
        return substr($this->encrypt($k, -1, '', str_repeat("\0", 32)), 0, 32);
    }

    public function __toString(): string
    {
        return 'ChaChaPoly';
    }
}