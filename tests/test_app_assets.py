"""Tests for browser-facing static assets (favicon and its HTML link)."""

from __future__ import annotations

import unittest

import tests  # noqa: F401  (configures WEBRECON_DB_PATH before the app import)

import app as web_app


ICO_MAGIC = b"\x00\x00\x01\x00"


class FaviconTests(unittest.TestCase):
    def setUp(self):
        self.client = web_app.app.test_client()

    def test_favicon_route_returns_a_real_icon(self):
        response = self.client.get("/favicon.ico")

        self.assertEqual(response.status_code, 200)
        self.assertTrue(
            response.mimetype in {"image/vnd.microsoft.icon", "image/x-icon"},
            response.mimetype,
        )
        self.assertTrue(response.data.startswith(ICO_MAGIC))

    def test_static_favicon_is_served(self):
        response = self.client.get("/static/favicon.ico")

        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.data.startswith(ICO_MAGIC))

    def test_index_declares_the_icon(self):
        response = self.client.get("/")

        self.assertEqual(response.status_code, 200)
        body = response.get_data(as_text=True)
        self.assertIn('rel="icon"', body)
        self.assertIn("/static/favicon.ico", body)

    def test_unknown_asset_still_returns_404(self):
        # The favicon fix must not turn missing assets into a catch-all.
        self.assertEqual(self.client.get("/static/missing-file.ico").status_code, 404)


if __name__ == "__main__":
    unittest.main()
