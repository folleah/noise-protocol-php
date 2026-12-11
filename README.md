# Noise Protocol for PHP

[![PHP 8.0+ (64-bit)](https://img.shields.io/badge/PHP-8.0%2B%20%2864--bit%29-777BB4?logo=php&logoColor=white)](./composer.json)
[![Noise revision 34](https://img.shields.io/badge/Noise-revision%2034-2F6F73)](https://noiseprotocol.org/noise.html)

Noise Protocol for PHP implements Noise handshakes and encrypted transport using
Sodium. Choose a handshake pattern based on which peer keys are known in advance,
then use the cipher states returned by the handshake to exchange encrypted messages.

## Use Noise Protocol for PHP

### Run the example

Use 64-bit PHP 8.0 or later with Sodium and Composer. From a source checkout, run

```sh
composer install
php example/example.php
```

**[Read the runnable XX example](./example/example.php)**

The example creates an initiator and a responder, completes an `XX` handshake,
and exchanges encrypted transport messages in both directions.

### Set up a handshake

Create a `ProtocolConfig` and a `HandshakeState` for each peer. Supply the local
static key pair as `s` when the pattern uses it, and the expected remote static
public key as `rs` when the pattern calls for it in a pre-message. Leave `e` unset
for normal operation so each handshake generates a fresh ephemeral key.

Pass a complete binary Noise message to each `readMessage()` call. If reading a
handshake message fails, start a new handshake state.

### Exchange transport messages

Use the cipher states from the final `ProtocolResponse` on both peers.

| Direction | Cipher state |
| --- | --- |
| Initiator to responder | `getCS1()` |
| Responder to initiator | `getCS2()` for interactive patterns |

Call `reKey()` on both cipher states for a direction at the same message boundary
to rotate the key. After the handshake, use `getHandshakeHash()` for channel binding
and `getRemoteStaticKey()` to retrieve the peer key for application-level identity checks.

## Supported protocols

| Component | Support |
| --- | --- |
| One-way handshakes | `N`, `K`, `X` |
| Interactive handshakes | `NN`, `NK`, `NX`, `KN`, `KK`, `KX`, `XN`, `XK`, `XX`, `IN`, `IK`, `IX` |
| Switch handshake | `XXfallback` |
| Pre-shared key modifiers | `psk0` through `psk3` where the corresponding message exists |
| Key agreement | X25519 |
| Authenticated encryption | ChaChaPoly or AESGCM |
| Hash | SHA256 or SHA512 |

AESGCM requires support from the local Sodium runtime. See the [Noise Protocol Framework specification](https://noiseprotocol.org/noise.html) for handshake properties and integration details.

### Use a pre-shared key

Pass the same array of binary 32-byte keys to both configurations. The array index
selects the PSK modifier. For example, `handshakePattern: HandshakePattern::NN` and
`presharedKeys: [2 => $sharedKey]` select `NNpsk2`. Index 0 inserts a PSK at the
start of message 1. Indexes 1 through 3 insert a PSK at the end of the corresponding
message.

### Switch from IK to XXfallback

Both peers configure `HandshakePattern::XX_FALLBACK` and their own static keys.
The original `IK` responder becomes the `XXfallback` initiator and writes first.
It passes the public ephemeral key from the first `IK` message as `re`. The
original `IK` initiator becomes the responder and supplies its original ephemeral
key pair as `e`. The application handles negotiation and decides when to switch.

## Development

After running `composer install`, check message limits, malformed messages, PSK
mismatches, rekeying, and nonce exhaustion.

```sh
php tests/state.php
```

To check interoperability, download the vector files and pass each one to the
runner. It compares handshake messages, transport messages, and the final
handshake hash for supported suites. [Cacophony vectors](https://github.com/tgalal/dissononce/blob/master/tests/vectors/cacophony.txt) · [Noise-C fallback vectors](https://github.com/rweather/noise-c/blob/master/tests/vector/noise-c-fallback.txt)

```sh
php tests/vectors.php path/to/cacophony.txt
php tests/vectors.php path/to/noise-c-fallback.txt
```

### Upgrade from an earlier revision

Update both peers together. Corrected cipher nonces and key derivation change
the wire format. Custom `CipherFunction` implementations take the current key in
`reKey(string $k)`.
