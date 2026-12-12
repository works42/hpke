# SPDX-License-Identifier: Apache-2.0
import json
from pathlib import Path
import unittest

from tools.upstream import verify_upstream


class OpenSSLBuild(unittest.TestCase):
    def test_configuration_and_upstream_sources(self):
        manifest = json.loads(Path('dist/wasm/build.json').read_text())
        source = Path(manifest['sourceDir'])
        makefile = (source / 'Makefile').read_text()
        self.assertIn('-DOPENSSL_AES_CONST_TIME', makefile)
        self.assertIn('-DOPENSSL_PEDANTIC_ZEROIZATION', makefile)
        archive = Path('dependencies.sha256').read_text().split()[1]
        self.assertEqual(verify_upstream(source, archive), manifest['upstreamSourceHash'])
