#!/usr/bin/env python3
"""Cloud Admin UI contract: identical operator design system, real pages
for every existing cloud API, planned-only where no API exists, no raw
JSON navigation, and no tour wording anywhere in the UI: the tour
no-auth mode was deleted 2026-12-29 and its dead button and wording
were removed in the cleanup train (stdlib unittest)."""

import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
PROD = ROOT / "adapters/cloudflare-worker/assets"
SHADOW = ROOT / "shadow/src"


def read(path):
    return path.read_text(encoding="utf-8") if path.exists() else ""


class CloudAdminUiContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.html = read(PROD / "admin.html")
        cls.css = read(PROD / "admin.css")
        cls.js = read(PROD / "admin.js")
        cls.shadow_html = read(SHADOW / "admin.html")
        cls.shadow_css = read(SHADOW / "admin.css")
        cls.shadow_js = read(SHADOW / "admin.js")
        cls.shadow_lib = read(SHADOW / "lib.rs")
        cls.shadow_worker = read(ROOT / "shadow/worker/src/lib.rs")

    def test_identical_assets_prod_and_shadow(self):
        self.assertEqual(self.html, self.shadow_html)
        self.assertEqual(self.css, self.shadow_css)
        self.assertEqual(self.js, self.shadow_js)
        self.assertIn("ADMIN_CSS", self.shadow_lib)
        self.assertIn("ADMIN_JS", self.shadow_lib)
        self.assertIn("sweeproute_cloud_shadow::ADMIN_CSS", self.shadow_worker)
        self.assertIn("sweeproute_cloud_shadow::ADMIN_JS", self.shadow_worker)
        self.assertNotIn("Shadow admin shell", self.shadow_worker)

    def test_design_tokens_and_signature(self):
        for token in ("#EEF2F0", "#14201D", "#0E7C6B", "#C4622D", "#B8860B",
                      "#D5DEDA", "#101816", "#182420", "#EDF3F0", "#2FBFA5",
                      "#E08A52", "#D9A441", "#2A3A34"):
            self.assertIn(token, self.css, f"missing design token {token}")
        for needle in ("split-rail", "ledger-row", "left-rail", "bottom-nav",
                       "menu-sheet", "prefers-reduced-motion", "overflow-x: clip"):
            self.assertIn(needle, self.html + self.css)

    def test_every_page_and_plain_english(self):
        for page in ("dashboard", "operators", "keys", "licence", "revoke",
                     "fees", "safety", "audit", "deployments", "settings"):
            self.assertIn(f'data-page="{page}"', self.html)
            self.assertIn(f'href="#{page}"', self.html)
        for text in ("Log out", "Testnet", "no real money", "Operators onboarded",
                     "Active", "Suspended", "Revoked", "Add operator",
                     "Save fee", "Audit log", "Deployments", "Theme",
                     "Cloud holds no money", "Existing paid deposits settle"):
            self.assertIn(text, self.html)

    def test_no_raw_json_nav_and_no_fake_routes(self):
        self.assertNotRegex(self.html, r'href="/admin/(operators|policies|audit-log|deployments)"')
        self.assertNotIn("/shadow/", self.js)
        self.assertNotIn("JSON.stringify(j", self.html + self.js)
        self.assertNotIn("<pre", self.html)

    def test_real_apis_wired(self):
        for route in ("/health", "/admin/operators", "/admin/operators/keys",
                      "/admin/signed-config", "/admin/licence/revoke",
                      "/admin/policies", "/admin/audit-log", "/admin/deployments"):
            self.assertIn(route, self.js, f"UI must call real route {route}")
        for scope in ("config-read", "heartbeat-write", "catchup-write"):
            self.assertIn(scope, self.html)

    def test_planned_only_where_no_api(self):
        # No admin GET for heartbeat, secret health, collector change, or
        # second fee approval exists: each must be labelled planned and
        # its control disabled, never faked.
        for label in ("Heartbeat list is planned", "Secret health is planned",
                      "Collector change is planned",
                      "Second approval is planned",
                      "Weekly tier editing is planned"):
            self.assertIn(label, self.html)
        self.assertGreaterEqual(self.html.count("disabled"), 4)

    def test_mobile_bottom_nav_clearance_and_split_rail_labels(self):
        # Fixed bottom nav must never cover the last content: mobile
        # content clears the nav height plus the device safe area, the
        # nav itself pads for the safe area, and the viewport opts in.
        self.assertIn("viewport-fit=cover", self.html)
        mobile = self.css.split("@media (max-width:760px)", 1)[1]
        self.assertRegex(
            mobile,
            r"\.content\{[^}]*padding:[^;}]*calc\(112px \+ env\(safe-area-inset-bottom",
        )
        self.assertRegex(
            mobile,
            r"\.bottom-nav\{[^}]*padding-bottom:env\(safe-area-inset-bottom",
        )
        self.assertRegex(
            mobile,
            r"scroll-padding-bottom:calc\(112px \+ env\(safe-area-inset-bottom",
        )
        # The operator segment is about 2% wide, so its in-bar amount
        # clips to a single digit on narrow screens. Hide the tiny
        # operator/platform in-bar labels there; the amounts stay
        # readable in the legend and fee preview text below the rail.
        self.assertRegex(
            mobile,
            r"\.split-rail \.rail-operator,\.split-rail \.rail-platform\{[^}]*font-size:0",
        )
        self.assertIn("Operator 0.20", self.html)
        self.assertIn("Platform USD 1.00 + 1%", self.html)
        self.assertIn("operator gets", self.js)
        self.assertIn("platform gets", self.js)

    def test_auth_session_and_no_storage(self):
        self.assertIn("ADMIN_AUTH_TOKEN", self.html)
        # The tour is deleted, not just disabled: no tour button, no
        # tour wording, and no tour mode may return to either copy of
        # the admin UI (prod assets and shadow assets stay identical).
        for text in (self.html, self.js, self.shadow_html, self.shadow_js):
            self.assertNotIn("tour", text.lower())
        self.assertNotIn("tour-btn", self.html + self.shadow_html)
        self.assertIn("Production stays locked", self.html)
        for token in ("localStorage", "sessionStorage"):
            self.assertNotIn(token, self.html + self.js)
        self.assertNotIn("innerHTML", self.js)


if __name__ == "__main__":
    unittest.main()
