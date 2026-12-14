# HPKE IPC v1

The process handles one request at a time, in order. Use a separate process for each concurrent request stream. No keys, contexts or sequence numbers are shared between requests.

## Framing

All integers are unsigned and big-endian. Lengths count bytes, excluding the length prefix itself. Fields are raw bytes with no padding, text encoding or terminator.

```text
frame    = u32(payload length) || payload
request  = u8(version) || u8(opcode) || fields
response = u8(version) || u8(opcode) || u8(status) || fields
B(x)     = u32(length of x) || x
```

Version is 1. On successful initialization the child writes one READY response (opcode 0, status 0, no fields). Wait for it before sending requests. Every complete request within the frame limit gets one response with the same opcode, unless the stream or process fails. Read the entire response before sending another request. When using Erlang Port with `{packet, 4}` (Elixir `{:packet, 4}`) send and receive just the payload. The port adds and removes the outer prefix.

## Operations

The table lists fields in wire order. Each entry represents one `B(x)`, including fixed-size keys. A dash means no fields. An empty field is four zero bytes. Missing fields and trailing bytes are invalid.

| Opcode | Operation | Request | Success |
| --- | --- | --- | --- |
| 0x01 | GenerateKeyPair | — | sk, pk |
| 0x02 | pk | sk | pk |
| 0x03 | DeserializePublicKey | pk | validated pk |
| 0x04 | SealBase | pk, info, aad, pt | enc, ct |
| 0x05 | OpenBase | enc, sk, info, aad, ct | pt |

Version 1 fixes the npm default suite to ML-KEM-768 (0x0041), HKDF-SHA384 (0x0002) and AES-256-GCM (0x0002). Each SealBase uses a fresh encapsulation. SealBase and OpenBase each use a new Base context at sequence zero. The host supplies the same `info` to key setup and the same `aad` to message authentication on both sides. Neither field is included in `ct`.

| Value | Size |
| --- | --- |
| Payload | at most 32 MiB |
| sk | 64-byte ML-KEM seed (d followed by z) |
| pk | 1184 bytes |
| enc | 1088 bytes |
| info, aad | 0 to 1 MiB each |
| pt | 0 to 16 MiB |
| ct | encrypted bytes followed by a 16-byte tag, 16 to 16777232 bytes total |

## Status and recovery

See the [cross-language error table](https://github.com/works42/hpke/blob/HEAD/docs/errors.md#native-and-elixir) for C, Elixir and JavaScript equivalents.

Status 0 means success. Every nonzero status has **no fields**. A failed seal releases neither output. Open releases plaintext only after authentication succeeds.

| Status | Meaning |
| --- | --- |
| 0x01 | Invalid input, including incorrect fixed lengths and ciphertext shorter than the tag |
| 0x02 | The ML-KEM provider rejected the public key encoding |
| 0x03 | Authentication failed, including a wrong key, info, AAD or altered enc, ciphertext or tag of valid length |
| 0x04 | Unsupported opcode, including a READY request |
| 0x05 | Unsupported version |
| 0x06 | Message or metadata exceeds its limit |
| 0x07 | Confirmed allocation failure while processing a complete request |
| 0x08 | Internal error, including failed randomness, key setup or an unclassified provider error |

A rejection at AEAD decryption finalization yields 0x03. Failures during key setup or earlier AEAD steps are classified separately. The process reports 0x07 for a failed response allocation or context allocation and for allocation failures identified by OpenSSL. When the backend supplies no specific reason, expect 0x08.

All replies use version 1. Payloads shorter than two bytes return opcode 0xff and status 0x01. After a complete error response the stream remains usable.

EOF between frames exits with code 0. Startup failure, a truncated frame, a payload over 32 MiB, failure to allocate the input frame, or a pipe error ends the process with code 1. No error response is guaranteed in these cases. Discard incomplete responses.

## Examples

Hex below includes the outer prefix. Bracketed values stand for raw bytes.

```text
READY               00 00 00 03  01 00 00
GenerateKeyPair     00 00 00 02  01 01
Key pair response   00 00 04 eb  01 01 00  00 00 00 40 [64 bytes sk]
                                           00 00 04 a0 [1184 bytes pk]
OpenBase rejected   00 00 00 03  01 05 03
OpenBase empty pt   00 00 00 07  01 05 00  00 00 00 00
```
