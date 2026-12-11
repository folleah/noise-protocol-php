<?php declare(strict_types=1);

namespace Invariance\NoiseProtocol\CipherFunction;

use Invariance\NoiseProtocol\ByteHelper;
use Invariance\NoiseProtocol\Exception\DecryptFailureException;
use Invariance\NoiseProtocol\Exception\NoiseProtocolException;

final class AesGcm implements CipherFunction
{
    public function __construct()
    {
        if (!sodium_crypto_aead_aes256gcm_is_available()) {
            throw new NoiseProtocolException("AesGcm cipher function is not available.");
        }
    }

    /**
     * @inheritDoc
     */
    public function encrypt(string $k, int $n, string $ad, string $plainText): string
    {
        $keyLength = strlen($k);
        if ($keyLength !== SODIUM_CRYPTO_AEAD_AES256GCM_KEYBYTES) {
            throw new NoiseProtocolException('Key length must be %s bytes, %s bytes provided.', SODIUM_CRYPTO_AEAD_AES256GCM_KEYBYTES, $keyLength);
        }

        return sodium_crypto_aead_aes256gcm_encrypt(
            $plainText,
            $ad,
            "\0\0\0\0" . strrev(ByteHelper::intAlloc($n, 8)),
            $k
        );
    }

    /**
     * @inheritDoc
     */
    public function decrypt(string $k, int $n, string $ad, string $cipherText): string
    {
        $keyLength = strlen($k);
        if ($keyLength !== SODIUM_CRYPTO_AEAD_AES256GCM_KEYBYTES) {
            throw new NoiseProtocolException('Key length must be %s bytes, %s bytes provided.', SODIUM_CRYPTO_AEAD_AES256GCM_KEYBYTES, $keyLength);
        }

        $res = sodium_crypto_aead_aes256gcm_decrypt(
            $cipherText,
            $ad,
            "\0\0\0\0" . strrev(ByteHelper::intAlloc($n, 8)),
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
        return 'AESGCM';
    }
}