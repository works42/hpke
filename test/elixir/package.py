#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Install the exact tarball from an isolated local Hex registry and boot a release."""
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
from threading import Thread

ROOT = Path(__file__).resolve().parents[2]
VERSION = json.loads((ROOT / 'package.json').read_text())['version']
PROJECT = """
defmodule Consumer.MixProject do
  use Mix.Project
  def project do
    [app: :consumer, version: "1.0.0",
     deps: [{:hpke, "VERSION", repo: "localhpke"}]]
  end
end
"""


def test(root):
    env = dict(os.environ, MIX_ENV='prod', HEX_HOME=str(root / 'hex'),
               NO_PROXY='127.0.0.1', no_proxy='127.0.0.1')
    registry = root / 'public'
    (registry / 'tarballs').mkdir(parents=True)
    shutil.copy(ROOT / 'build' / 'hex' / f'hpke-{VERSION}.tar', registry / 'tarballs')
    run = partial(subprocess.run, check=True, cwd=root, env=env, timeout=90)
    run(['openssl', 'genrsa', '-out', 'key.pem', '2048'])
    run(['mix', 'hex.registry', 'build', 'public', '--name=localhpke', '--private-key=key.pem'])
    (root / 'mix.exs').write_text(PROJECT.replace('VERSION', VERSION))
    handler = partial(SimpleHTTPRequestHandler, directory=registry)
    with ThreadingHTTPServer(('127.0.0.1', 0), handler) as server:
        Thread(target=server.serve_forever, daemon=True).start()
        try:
            run(['mix', 'hex.repo', 'add', 'localhpke', f'http://127.0.0.1:{server.server_port}',
                 '--public-key=public/public_key'])
            run(['mix', 'deps.get', '--only', 'prod'])
        finally:
            server.shutdown()
    run(['mix', 'release'])
    release = root / '_build/prod/rel/consumer'
    priv = release / 'lib' / f'hpke-{VERSION}' / 'priv'
    for name in ('LICENSE', 'LICENSE.openssl', 'LICENSE.musl'):
        if (priv / name).read_bytes() != (ROOT / 'build/linux-amd64' / name).read_bytes():
            raise SystemExit(f'Invalid {name} in release')
    for target in ('linux-amd64', 'linux-arm64'):
        installed = priv / target / 'hpke'
        original = ROOT / 'build' / target / 'hpke'
        if not os.access(installed, os.X_OK) or installed.read_bytes() != original.read_bytes():
            raise SystemExit(f'Invalid {target} in release')
    shutil.rmtree(root / 'deps')
    # Exercise the published example in the installed application.
    readme = (ROOT / 'elixir' / 'README.md').read_text()
    example = readme.split('```elixir\n', 1)[1].split('```', 1)[0]
    run([release / 'bin/consumer', 'eval',
         '{:ok, _} = Application.ensure_all_started(:consumer)\n' + example])
    print('Hex release consumer passed')


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as tmp:
        test(Path(tmp))
