#!/usr/bin/env python3
"""Admin visual proof contract gate (stdlib unittest only).

Prepares admin visual proof by asserting the embedded Cloudflare Worker
admin UI keeps its responsive, accessibility, and security contract:
viewport/color-scheme metadata, external-only assets compatible with the
CSP, dark-mode and mobile overflow CSS, memory-only token storage, and the
static-asset security headers in admin.rs.
"""

import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
ASSETS = ROOT / "adapters/cloudflare-worker/assets"
ADMIN_RS = ROOT / "adapters/cloudflare-worker/src/admin.rs"


class AdminVisualContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.html = (ASSETS / "admin.html").read_text(encoding="utf-8")
        cls.css = (ASSETS / "admin.css").read_text(encoding="utf-8")
        cls.js = (ASSETS / "admin.js").read_text(encoding="utf-8")
        cls.admin_rs = ADMIN_RS.read_text(encoding="utf-8")

    def test_viewport_and_color_scheme_meta(self) -> None:
        self.assertRegex(
            self.html,
            r'<meta\s+name="viewport"\s+content="[^"]*width=device-width',
            "admin.html must declare a responsive viewport",
        )
        self.assertRegex(
            self.html,
            r'<meta\s+name="color-scheme"\s+content="light dark"',
            "admin.html must declare color-scheme light dark",
        )

    def test_external_assets_without_inline_script_or_style(self) -> None:
        self.assertRegex(
            self.html,
            r'<link\s+rel="stylesheet"\s+href="/admin\.css"\s*/?>',
            "admin.html must load /admin.css as an external stylesheet",
        )
        scripts = re.findall(
            r"<script\b([^>]*)>(.*?)</script>", self.html, flags=re.IGNORECASE | re.DOTALL
        )
        self.assertEqual(len(scripts), 1, "admin.html must contain exactly one <script> tag")
        attrs, body = scripts[0]
        self.assertRegex(
            attrs,
            r'\bsrc="/admin\.js"',
            "the script tag must load /admin.js as an external asset",
        )
        self.assertEqual(
            body.strip(),
            "",
            "admin.html must not contain an inline <script> body (CSP script-src 'self')",
        )
        self.assertNotRegex(
            self.html,
            r"<style\b",
            "admin.html must not contain a <style> block (CSP style-src 'self')",
        )
        self.assertNotRegex(
            self.html,
            r"\sstyle\s*=",
            "admin.html must not contain style= attributes (CSP style-src 'self')",
        )

    def test_css_dark_mode_mobile_query_and_overflow_guard(self) -> None:
        self.assertIn(
            "prefers-color-scheme: dark",
            self.css,
            "admin.css must support dark mode via prefers-color-scheme",
        )
        self.assertRegex(
            self.css,
            r"@media\s*\(\s*max-width\s*:\s*\d+px\s*\)",
            "admin.css must include a max-width mobile media query",
        )
        overflow_rule = re.search(
            r"html\s*,\s*body\s*\{[^}]*overflow-x\s*:\s*(clip|hidden)",
            self.css,
            flags=re.DOTALL,
        )
        self.assertIsNotNone(
            overflow_rule,
            "admin.css must protect html/body with overflow-x: clip or hidden",
        )

    def test_no_web_storage_in_ui_assets(self) -> None:
        for name, text in (("admin.html", self.html), ("admin.js", self.js)):
            for token in ("localStorage", "sessionStorage"):
                self.assertNotIn(
                    token,
                    text,
                    f"{name} must never use {token}; the admin token is memory-only",
                )

    def test_static_asset_security_headers(self) -> None:
        match = re.search(r"fn static_asset\b.*?\n\}", self.admin_rs, flags=re.DOTALL)
        self.assertIsNotNone(match, "admin.rs must define static_asset")
        body = match.group(0)
        self.assertRegex(
            body,
            r'headers\.set\(\s*"content-security-policy",\s*'
            r'"[^"]*frame-ancestors \'none\'[^"]*",?\s*\)',
            "static_asset must set content-security-policy with frame-ancestors 'none'",
        )
        self.assertIn(
            'headers.set("x-frame-options", "DENY")',
            body,
            "static_asset must set x-frame-options DENY",
        )
        self.assertIn(
            'headers.set("x-content-type-options", "nosniff")',
            body,
            "static_asset must set x-content-type-options nosniff",
        )


if __name__ == "__main__":
    unittest.main()
