# hpke for Linux

`hpke` runs as a child process on Linux amd64 and arm64. It uses the same C core and OpenSSL sources as the npm package. The executable is statically linked and runs in Alpine without Node.js, WASM, OpenSSL packages or configuration files.

## Download

From the same [release](https://github.com/works42/hpke/releases), download `SHA256SUMS` and `hpke-linux-amd64.tar.gz` or `hpke-linux-arm64.tar.gz`. In a fresh directory, verify and unpack the archive for your target.

```sh
sha256sum --check --ignore-missing SHA256SUMS
tar -xzf hpke-linux-amd64.tar.gz  # substitute arm64 as needed
```

Run `./hpke` from that directory. Retain the build manifest and license files.

## Build

From the repository root, with Python 3.12+, curl and Docker on Linux:

```sh
python3 tools/build-native.py --target linux-amd64
python3 tools/build-native.py --target linux-arm64
```

Omit `--target` to build for the host architecture. Set `JOBS` to control make parallelism (default 4). The builder uses Alpine, Clang/LLD, LLVM, binutils, Perl, make and target musl headers and static libraries. It can compile either target without emulation. The OpenSSL archive is pinned in `dependencies.sha256` and checked against the same source manifest as WASM. Native builds retain assembly and OS entropy.

Each `build/linux-*/` directory contains `hpke`, a build manifest and the project, OpenSSL and musl licenses. Keep these notices with redistributed binaries. The Alpine image is pinned by digest. Alpine package revisions can change between builds.

Verify a build with `python3 tools/build-native.py --check --target linux-amd64` or use `linux-arm64`. This requires GNU `readelf` (binutils). It checks source and binary hashes, the pinned OpenSSL source digest, the ELF architecture, static linkage and license copies. If the archive cache is empty, verification fetches the pinned archive.

## Run

Start the executable without arguments, wait for READY, then exchange [IPC v1](ipc.md) frames over stdin and stdout. Close stdin between frames to exit. This example sends only an unsupported opcode and prints the READY and error frames:

```sh
printf '\000\000\000\002\001\377' | build/linux-amd64/hpke | od -An -tx1
# 00 00 00 03 01 00 00 00 00 00 03 01 ff 04
```

Use private pipes. Requests and replies may contain raw private keys and plaintext. Keep them out of logs and command lines. The process disables core dumps and clears its request, response and cryptographic buffers after use. The host owns its copies and controls swap, process supervision and timeouts. After a timeout or incomplete response, discard the process and any partial frame.

## Test

```sh
# Same architecture as the host
python3 tools/build-native.py
python3 test/executable/verify.py
python3 test/executable/stress.py build/linux-amd64/hpke
# With the npm SDK built (npm ci && npm run build)
node --test test/executable/interop.test.mjs
```

Use the matching binary path on arm64. The interoperability test verifies the host build and checks that its OpenSSL source digest matches WASM. Setting `HPKE_BIN` selects a custom executable and skips the native manifest check. Verify cross-built binaries separately before running them through an emulator.

The stress test runs seven requests per round with a total timeout of 300 seconds. Use `--rounds 142858 --timeout 600` for over a million requests. The [native security checks](../docs/security-assurance.md) also run the process under sanitizers and fuzz the IPC decoder.

## Elixir and Hex

With Elixir 1.17+ and Hex installed, stage the host build from the repository
root. Substitute `linux-arm64` on arm64.

```sh
python3 tools/build-native.py
python3 tools/build-hex.py --stage linux-amd64
(cd elixir && mix test)
```

Use `{:hpke, path: "/absolute/path/to/hpke/elixir"}` in a local Mix project.
See [HPKE for Elixir](../elixir/README.md) for usage.

After building both targets, run `python3 tools/build-hex.py` to create
`build/hex/hpke-<version>.tar`. Run `python3 test/elixir/package.py` to install it
from a temporary local Hex registry and test a production Mix release.
