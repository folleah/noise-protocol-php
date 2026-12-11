<?php declare(strict_types=1);

namespace Invariance\NoiseProtocol;

final class ByteHelper
{
    public static function intAlloc(int $value, int $length): string
    {
        $bytes = '';
        for ($i = 0; $i < $length; ++$i) {
            $bytes .= chr($value & 0xff);
            $value >>= 8;
        }

        return $bytes;
    }
}
