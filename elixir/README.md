# HPKE for Elixir

HPKE Base mode with ML-KEM-768, HKDF-SHA384 and AES-256-GCM.
Requires Elixir 1.17+ on Linux amd64 or arm64, including Alpine.
The Hex package bundles the native executable.

## Install

For a published release, add `{:hpke, "~> 0.3.0"}` to your dependencies in
`mix.exs` and run `mix deps.get`. For a checkout, [build the executable first](https://github.com/works42/hpke/tree/main/native#elixir-and-hex).

## Usage

```elixir
{:ok, {sk, pk}} = HPKE.generate_key_pair()
{:ok, ^pk} = HPKE.pk(sk)
{:ok, ^pk} = HPKE.deserialize_public_key(pk)

info = "example/v1"
aad = <<1>>
{:ok, {enc, ct}} = HPKE.seal_base(pk, info, aad, "hello")
{:ok, "hello"} = HPKE.open_base(enc, sk, info, aad, ct)
```

Arguments are binaries in the same order as the JavaScript default suite.
Keep both `enc` and `ct`. Supply the same `info` and `aad` when opening, using
`<<>>` for empty values. Each can be up to 1 MiB. Plaintext is limited to 16 MiB.

Handle `{:error, reason}` before using a result. Base mode does not authenticate
the sender. Keep secrets out of logs. The BEAM cannot guarantee immediate erasure.

## Errors

Public functions return `{:ok, value}` or `{:error, reason}`. Match on the reason
atom. The worker never replays a failed exchange.

| Reason | Handling |
| --- | --- |
| `:invalid_input` | Check binary types, fixed lengths and the 16-byte minimum ciphertext length. |
| `:invalid_public_key` | Check the public key encoding. |
| `:authentication_failed` | Reject the message. No plaintext is returned. |
| `:message_too_large` | Reduce the message, info or AAD to fit the limits above. |
| `:busy` | The worker rejected the request before sending it. Reduce concurrency or retry later. |
| `:timeout` | The deadline expired. The operation may already have run. |
| `:unavailable` | The worker or executable was unavailable. Check the application and supervisor. |
| `:protocol_error` | Check the executable version and IPC response format. |
| `:out_of_memory` | Reduce memory pressure before retrying. |
| `:internal_error` | Investigate the native runtime before retrying. |

Startup can fail with `{:invalid_config, :timeout}`, `:unsupported_platform`,
`:invalid_executable` or `:hpke_start_failed`. A failed startup handshake can also
report `:timeout` or `:unavailable`. OTP may wrap these reasons in a supervisor
or application error. See the [cross-language error table](https://github.com/works42/hpke/blob/HEAD/docs/errors.md#native-and-elixir).

## Runtime

OTP starts one supervised process. Calls run serially and can return `:busy`
under load. The timeout includes waiting. A lost response causes a restart
without replaying the request.

Optional settings in `config/runtime.exs` are `:timeout` (default 5000 ms)
and `:executable` (absolute path to a trusted [IPC v1](https://github.com/works42/hpke/blob/main/native/ipc.md) executable).
