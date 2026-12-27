#!/usr/bin/env python3
"""Offline tests for route validation, upstream selection and proxy config switch."""
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import gate  # noqa: E402
import set_proxy_route as spr  # noqa: E402

SAMPLE = """[Server]
Host=127.0.0.1
[Channels]
GFX=true
Passthrough=drdynvc,rdpdr,rdpsnd,cliprdr,{gfx},Microsoft::Windows::RDS::CoreInput,Microsoft::Windows::RDS::MouseCursor
RemoteApp=false
[Target]
Host=192.0.2.10
""".format(gfx=spr.GRAPHICS)


def cfg(**kw):
    base = {"listen_port": 3389, "upstream": "127.0.0.1:13390",
            "whitelist": ["user@example.com"], "mode": "learning"}
    base.update(kw)
    return gate.validate_config(base)


class RouteConfigTests(unittest.TestCase):
    def test_default_direct(self):
        c = cfg()
        self.assertEqual(c["route"] if "route" in c else "direct", "direct")
        self.assertEqual(gate.upstream_for_route(c), "127.0.0.1:13390")

    def test_reencode_same_upstream_fallback(self):
        c = cfg(route="reencode")
        self.assertEqual(gate.upstream_for_route(c), "127.0.0.1:13390")

    def test_reencode_dedicated_upstream(self):
        c = cfg(route="reencode", upstream_reencode="127.0.0.1:13391")
        self.assertEqual(gate.upstream_for_route(c), "127.0.0.1:13391")

    def test_bad_route(self):
        with self.assertRaises(ValueError):
            cfg(route="gfx-reencode")

    def test_bad_upstream_reencode(self):
        with self.assertRaises(ValueError):
            cfg(route="reencode", upstream_reencode="not-a-host-port")
        with self.assertRaises(ValueError):
            cfg(route="reencode", upstream_reencode="127.0.0.1:99999")


class ProxyRouteTests(unittest.TestCase):
    def test_direct_to_reencode_disables_gfx_and_removes_passthrough(self):
        out = spr.switch_route(SAMPLE, "reencode")
        self.assertIn("GFX=false", out)
        self.assertIn("Passthrough=drdynvc,rdpdr,rdpsnd,cliprdr,Microsoft::Windows::RDS::CoreInput,Microsoft::Windows::RDS::MouseCursor", out)
        self.assertNotIn("Microsoft::Windows::RDS::Graphics", out)
        self.assertIn("RemoteApp=false", out)
        self.assertIn("[Target]", out)

    def test_reencode_to_direct_restores_gfx_and_passthrough(self):
        back = spr.switch_route(spr.switch_route(SAMPLE, "reencode"), "direct")
        self.assertIn("GFX=true", back)
        self.assertIn("Microsoft::Windows::RDS::Graphics", back)
        self.assertIn("RemoteApp=false", back)
        def passthrough(text):
            line = [l for l in text.splitlines() if l.startswith("Passthrough=")][0]
            return set(line.split("=", 1)[1].split(","))
        self.assertEqual(passthrough(back), passthrough(SAMPLE))

    def test_direct_from_config_without_passthrough_inserts_line(self):
        src = "[Channels]\nGFX=false\nRemoteApp=false\n"
        out = spr.switch_route(src, "direct")
        self.assertIn("GFX=true", out)
        self.assertIn("Passthrough=" + spr.GRAPHICS, out)

    def test_reencode_does_not_add_passthrough(self):
        src = "[Channels]\nGFX=true\n"
        out = spr.switch_route(src, "reencode")
        self.assertIn("GFX=false", out)
        self.assertNotIn("Passthrough", out)

    def test_missing_channels_rejected(self):
        with self.assertRaises(ValueError):
            spr.switch_route("[Server]\nHost=127.0.0.1\n", "direct")

    def test_blacklist_mode_rejected(self):
        with self.assertRaises(ValueError):
            spr.switch_route("[Channels]\nPassthroughIsBlacklist=true\nGFX=false\n", "reencode")


if __name__ == "__main__":
    unittest.main(verbosity=2)
