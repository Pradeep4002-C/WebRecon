"""The demo locates a complete TLS pair independently of the caller's cwd."""
import runpy
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


class HTTPSDemoTests(unittest.TestCase):
    def test_repo_relative_certificate_and_key_stay_paired(self):
        source = Path(__file__).resolve().parents[1] / "target" / "https_server.py"
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            script = root / "target" / source.name
            script.parent.mkdir()
            shutil.copyfile(source, script)
            certs = root / "certs"
            for directory in (certs, certs / "local"):
                with self.subTest(directory=directory.name):
                    directory.mkdir()
                    with patch("http.server.HTTPServer") as server, patch("ssl.SSLContext") as tls:
                        runpy.run_path(str(script))
                        tls.return_value.load_cert_chain.assert_called_once_with(
                            certfile=directory / "server.crt", keyfile=directory / "server.key"
                        )
                        self.assertEqual(server.call_args.args[0], ("127.0.0.1", 8443))
