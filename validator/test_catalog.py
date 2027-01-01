"""Tests for the validator and catalog operations: python3 -m unittest discover validator"""

from __future__ import annotations

import hashlib
import io
import json
import struct
import sys
import tempfile
import unittest
import zipfile
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import azomdash  # noqa: E402
import catalog  # noqa: E402

TELEMETRY = {"sectors": [{"url": u} for u in (
    "v1/gameData/Rpm", "v1/gameData/SpeedKmh", "v1/gameData/Gear", "v1/gameData/TyrePressureFL&kpa")]}
DISPLAY_MAP = {"displays": {
    "W17 Display": {"width": 780, "height": 248, "shape": "Rectangle", "note": "CS Pro"},
    "W18 Display": {"width": 780, "height": 248, "shape": "Rectangle", "note": "KS Pro"},
    "W20 Display": {"width": 780, "height": 248, "shape": "Rectangle", "note": "Mustang GTD"},
    "W13 Display": {"width": 847, "height": 480, "shape": "Rectangle", "note": "FSR V2"},
    "W06 Display": {"width": 847, "height": 480, "shape": "CircularTrapezoid", "note": "ESSENZA SCV12"},
    "S09 Display": {"width": 1280, "height": 720, "shape": "Rectangle", "note": "CM2"},
}}
CHANNELS = azomdash.Channels(TELEMETRY)
DISPLAYS = azomdash.Displays(DISPLAY_MAP)


def png(w: int, h: int, seed: int = 0) -> bytes:
    def chunk(kind, body):
        return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body) & 0xFFFFFFFF)
    raw = b"".join(b"\x00" + bytes([(seed + x) % 256 for x in range(w)]) for _ in range(h))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 0, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b""))


IMAGE = png(4, 4, seed=7)
IMAGE_HEX = hashlib.md5(IMAGE).hexdigest()


def dashboard(name="Test", targets=("W17 Display",), width=780, height=248, extra_nodes=0, x=10, images=True) -> dict:
    children = [{"id": 2, "type": "Text.qml", "general": {"x": x, "y": 20, "width": 100, "height": 40},
                 "binding": {"text.text": {"methods": ["v1/gameData/Rpm", "_result"]}}}]
    if images:
        children.append({"id": 3, "type": "Image.qml", "general": {"x": 200, "y": 20, "width": 64, "height": 64},
                         "image": {"src": f"MD5/{IMAGE_HEX}.png"}})
    children += [{"id": 10 + i, "type": "Rectangle.qml"} for i in range(extra_nodes)]
    return {
        "type": "Window.qml", "id": 0, "name": name, "lastModified": 1,
        "general": {"width": width, "height": height},
        "window": {"GUID": "{x}", "idealDeviceInfos": [{"productType": t, "hardwareVersion": "RS21-W08"} for t in targets]},
        "children": [{"id": 1, "type": "Screen.qml", "general": {"width": width, "height": height}, "children": children}],
    }


def bundle_bytes(root=None, manifest=None, images=None, previews=None) -> bytes:
    root = root if root is not None else dashboard()
    manifest = manifest or azomdash.Manifest(name="Test", author="tester")
    images = [(IMAGE_HEX, "png", IMAGE)] if images is None else images
    previews = [png(780, 248)] if previews is None else previews
    return azomdash.write(manifest, json.dumps(root).encode("utf-8"), images, previews)


def read(data: bytes) -> azomdash.ReadResult:
    return azomdash.read(data, CHANNELS, DISPLAYS)


def codes(result) -> set[str]:
    return {p.code for p in result.problems}


def zip_of(*entries) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for path, data in entries:
            z.writestr(path, data)
    return buf.getvalue()


class FormulaPolicy(unittest.TestCase):
    ALLOWED = [
        "DataCorePlugin.GameData.SpeedKmh",
        "[SpeedKmh] * 0.621",
        "[DataCorePlugin.GameData.Rpms] / [CarSettings_MaxRPM]",
        "[Gear] == 'R' ? -1 : [Gear]",
        "if([a] > 1, round([b], 2), 0)",
        "format([x], '0.0')",
        "[readtextfile('x')]",
        "'readtextfile(1)' + [a]",
        "'it\\'s readtextfile(' + [a]",
        "driverbestlap(1)",
        "isnull([a], 0) and not([b])",
    ]
    DENIED = [
        ("js: return 1", "Javascript"),
        ("  JS:return $prop('x')", "Javascript"),
        ("\u200bjs:readtextfile('c:/x')", "Character"),
        ("readtextfile('c:/a.txt')", "Function"),
        ("ReadTextFile ('c:/a.txt')", "Function"),
        ("downloadstring(0, 'http://x/' + [a])", "Function"),
        ("downloadstringasync(0, 'http://x')", "Function"),
        ("triggeraction('x')", "Function"),
        ("writehid('0x1,0x2', '0x00')", "Function"),
        ("gethidmessage('0x1,0x2', '*')", "Function"),
        ("2readtextfile('x')", "Function"),
        ("[a]+{readtextfile('x')}", "Function"),
        ("READTEXTF\u0130LE('x')", "Function"),
        ('"readtextfile(\'x\')"', "Character"),
        ("[a] + unknownfn(1)", "Function"),
        ("[a] + '\U0001F600'", "Character"),
        ("a" * 1025, "TooLong"),
        ("   ", "Empty"),
    ]

    def test_allowed(self):
        for f in self.ALLOWED:
            self.assertEqual(azomdash.check_formula(f)[0], "Allowed", f)

    def test_denied(self):
        for f, verdict in self.DENIED:
            self.assertEqual(azomdash.check_formula(f)[0], verdict, f)


class Display(unittest.TestCase):
    def info(self, **kw):
        return azomdash.display_info(dashboard(**kw), DISPLAYS)

    def test_targets_and_fits(self):
        d = self.info(targets=("W17 Display", "W20 Display"))
        self.assertEqual(d.fit_for("W17 Display", DISPLAYS), "Exact")
        self.assertEqual(d.fit_for("W18 Display", DISPLAYS), "Compatible")
        self.assertEqual(d.fit_for("W13 Display", DISPLAYS), "Incompatible")
        self.assertEqual(d.fit_for(None, DISPLAYS), "Unknown")
        self.assertEqual(d.fits(DISPLAYS), ["W17 Display", "W20 Display", "W18 Display"])

    def test_same_size_different_shape(self):
        d = self.info(targets=("W13 Display",), width=847, height=480)
        self.assertEqual(d.fit_for("W06 Display", DISPLAYS), "Incompatible")
        ambiguous = self.info(targets=(), width=847, height=480)
        self.assertEqual(ambiguous.shape, "")
        self.assertEqual(ambiguous.fit_for("W06 Display", DISPLAYS), "Compatible")

    def test_stale_target_dropped_unknown_kept(self):
        self.assertEqual(self.info(targets=("W13 Display",)).targets, [])
        d = self.info(targets=("W99 Display",), width=1449, height=720)
        self.assertEqual(d.targets, ["W99 Display"])
        self.assertEqual(d.fit_for("S09 Display", DISPLAYS), "Incompatible")


class Bundle(unittest.TestCase):
    def test_good(self):
        r = read(bundle_bytes())
        self.assertTrue(r.ok, r.problems)
        self.assertEqual(r.bundle.nodes, 4)
        self.assertEqual(r.bundle.display.targets, ["W17 Display"])

    def test_deterministic(self):
        self.assertEqual(bundle_bytes(), bundle_bytes())

    def test_archive_rules(self):
        man = azomdash.Manifest(name="Test").to_json_text().encode()
        mz = json.dumps(dashboard()).encode()
        self.assertIn("NotBundle", codes(read(b"hello")))
        self.assertIn("BadEntry", codes(read(zip_of(("manifest.json", man), ("dashboard/dashboard.mzdash", mz),
                                                    ("../evil.dll", b"x")))))
        self.assertIn("BadEntry", codes(read(zip_of(("manifest.json", man), ("dashboard/dashboard.mzdash", mz),
                                                    ("dashboard/x.exe", b"x")))))
        self.assertIn("BadEntry", codes(read(zip_of(("manifest.json", man), ("dashboard/dashboard.mzdash", mz),
                                                    ("dashboard/dashboard.mzdash", mz)))))
        self.assertIn("NotBundle", codes(read(zip_of(("manifest.json", man)))))
        self.assertIn("TooLarge", codes(read(zip_of(("manifest.json", man), ("dashboard/dashboard.mzdash", mz),
                                                    (f"dashboard/Resource/MD5/{'0' * 32}.png", b"\0" * (20 << 20))))))
        gap = zip_of(("manifest.json", man), ("dashboard/dashboard.mzdash", mz), ("dashboard/2.png", png(4, 4)))
        self.assertIn("PreviewBad", codes(read(gap)))
        newer = man.replace(b'"format": 1', b'"format": 2')
        self.assertIn("NewerFormat", codes(read(zip_of(("manifest.json", newer), ("dashboard/dashboard.mzdash", mz)))))

    def test_manifest_rules(self):
        def with_manifest(**kw):
            return codes(read(bundle_bytes(manifest=azomdash.Manifest(**{"name": "Test", **kw}))))
        self.assertIn("BadName", with_manifest(name="CON"))
        self.assertIn("BadName", with_manifest(name="a/b"))
        self.assertIn("BadName", with_manifest(name=" padded"))
        self.assertIn("BadLicense", with_manifest(license="GPL"))
        self.assertIn("BadField", with_manifest(tags=["Bad Tag"]))
        self.assertIn("BadField", with_manifest(author="x" * 65))
        self.assertIn("BadManifest", with_manifest(id="../x"))
        self.assertEqual(azomdash.normalize_tag("  GT3  Endurance!! "), "gt3-endurance")
        dup = '{"format":1,"version":1,"name":"T","license":"CC-BY-4.0","mappings":{"v1/a":"x","V1/A":"y"}}'
        self.assertEqual(azomdash.parse_manifest(dup)[1].code, "BadManifest")
        null_tags = '{"format":1,"version":1,"name":"T","license":"CC-BY-4.0","tags":null}'
        self.assertEqual(azomdash.parse_manifest(null_tags)[1].code, "BadManifest")

    def test_content_rules(self):
        self.assertIn("ImageMissing", codes(read(bundle_bytes(images=[]))))
        bad = IMAGE + b"\0"
        self.assertIn("ImageBad", codes(read(bundle_bytes(images=[(IMAGE_HEX, "png", bad)]))))
        extra = png(2, 2, seed=1)
        self.assertIn("ImageExtra", codes(read(bundle_bytes(
            images=[(IMAGE_HEX, "png", IMAGE), (hashlib.md5(extra).hexdigest(), "png", extra)]))))
        self.assertIn("TooManyNodes", codes(read(bundle_bytes(root=dashboard(extra_nodes=900)))))
        dup_ids = dashboard()
        dup_ids["children"][0]["children"][0]["id"] = 1
        self.assertIn("BadMzdash", codes(read(bundle_bytes(root=dup_ids))))
        self.assertIn("PreviewBad", codes(read(bundle_bytes(previews=[b"\x89PNGnot"]))))
        self.assertIn("PreviewBad", codes(read(bundle_bytes(previews=[png(2000, 248)]))))

    def test_mappings(self):
        def mapped(url, value):
            m = azomdash.Manifest(name="Test", mappings={url: value})
            return read(bundle_bytes(manifest=m))
        self.assertTrue(mapped("v1/gameData/Rpm", "[Rpms] * 1").ok)
        for url, value, why in (("v1/gameData/Rpm", "js: return 1", "Javascript"),
                                ("v1/gameData/Rpm", "downloadstring(0,'x'+readtextfile('c:/x'))", "Function"),
                                ("v1/gameData/SpeedKmh", "[SpeedKmh]", "NotUsed"),
                                ("v1/gameData/Nope", "[Rpms]", "NotUsed")):
            r = mapped(url, value)
            self.assertTrue(any(p.code == "MappingRejected" and p.args[1] == why for p in r.problems), (url, why))
        legacy = mapped("v1/gameData/Rpm", "MozaPlugin.AZOM.Foo")
        self.assertEqual(legacy.bundle.manifest.mappings["v1/gameData/Rpm"], "AzomPlugin.Foo")

    def test_custom_channel_mapping(self):
        root = dashboard()
        root["children"][0]["children"][0]["binding"]["text.text"]["methods"][0] = "v1/gameData/MyCustom"
        bare = read(bundle_bytes(root=root))
        self.assertTrue(bare.ok)
        self.assertIn("UnknownChannels", codes(bare))
        mapped = read(bundle_bytes(root=root, manifest=azomdash.Manifest(
            name="Test", mappings={"v1/gameData/MyCustom": "[DataCorePlugin.GameData.Rpms] / 100"})))
        self.assertTrue(mapped.ok, mapped.problems)
        self.assertEqual(codes(mapped), set())

    def test_unit_variant_channel_is_known(self):
        root = dashboard()
        root["children"][0]["children"][0]["binding"]["text.text"]["methods"][0] = "v1/gameData/TyrePressureFL&kpa"
        self.assertEqual(read(bundle_bytes(root=root)).bundle.channels, ["v1/gameData/TyrePressureFL&kpa"])
        self.assertNotIn("UnknownChannels", codes(read(bundle_bytes(root=root))))


class Fingerprints(unittest.TestCase):
    def test_exact_ignores_rename_and_resave(self):
        a, b = dashboard(name="One"), dashboard(name="Two")
        b["lastModified"], b["window"]["GUID"] = 99, "{y}"
        self.assertEqual(azomdash.exact_fingerprint(a, json.dumps(a)), azomdash.exact_fingerprint(b, json.dumps(b)))

    def test_exact_changes_with_content(self):
        a, b = dashboard(), dashboard(x=300)
        self.assertNotEqual(azomdash.exact_fingerprint(a, json.dumps(a)), azomdash.exact_fingerprint(b, json.dumps(b)))

    def test_near_copy_scores_high(self):
        a, b = dashboard(extra_nodes=20), dashboard(extra_nodes=20, x=13)  # nudged within the 8 px grid
        self.assertGreaterEqual(azomdash.structural_similarity(azomdash.minhash(a), azomdash.minhash(b)), 0.8)
        c = dashboard(targets=("S09 Display",), width=1280, height=720, images=False)
        c["children"][0]["children"] = [{"id": 5 + i, "type": "Ellipse.qml", "general": {"x": i * 40, "y": 600}}
                                        for i in range(25)]
        self.assertLess(azomdash.structural_similarity(azomdash.minhash(a), azomdash.minhash(c)), 0.5)


class CatalogFlow(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.data = self.root / "data"
        self.data.mkdir()
        (self.data / "Telemetry.json").write_text(json.dumps(TELEMETRY))
        (self.data / "DjsonDisplayMap.json").write_text(json.dumps(DISPLAY_MAP))
        self.cat = self.root / "catalog"
        (self.cat / "dashboards").mkdir(parents=True)

    def tearDown(self):
        self.tmp.cleanup()

    def check(self, data, pending=(), update_of=None):
        return catalog.check(data, self.cat, self.data, list(pending), update_of)

    def publish(self, data, dash_id="abc123defg", owner="0" * 64):
        return catalog.publish(data, self.cat, self.data, dash_id, owner, self.root / "out")

    def test_check_good_and_bad(self):
        v = self.check(bundle_bytes())
        self.assertTrue(v["ok"], v)
        self.assertEqual(v["display"]["fits"], ["W17 Display", "W18 Display", "W20 Display"])
        bad = self.check(bundle_bytes(images=[]))
        self.assertFalse(bad["ok"])
        self.assertEqual(bad["errors"][0]["code"], "ImageMissing")
        self.assertIn(IMAGE_HEX, bad["errors"][0]["text"])

    def test_catalog_license(self):
        nc = bundle_bytes(manifest=azomdash.Manifest(name="Test", license="CC-BY-NC-4.0"))
        self.assertTrue(read(nc).ok)
        v = self.check(nc)
        self.assertFalse(v["ok"])
        self.assertEqual([e["code"] for e in v["errors"]], ["BadLicense"])

    def test_review_images(self):
        previews = [png(780, 248), png(780, 248, seed=1)]
        out = self.root / "review"
        v = catalog.check(bundle_bytes(previews=previews), self.cat, self.data, [], None, out)
        self.assertTrue(v["ok"], v)
        self.assertEqual(sorted(p.name for p in out.iterdir()), sorted(["1.png", "2.png", f"{IMAGE_HEX}.png"]))
        self.assertEqual((out / "2.png").read_bytes(), previews[1])
        self.assertEqual((out / f"{IMAGE_HEX}.png").read_bytes(), IMAGE)
        refused = self.root / "refused"
        self.assertFalse(catalog.check(bundle_bytes(images=[]), self.cat, self.data, [], None, refused)["ok"])
        self.assertFalse(refused.exists())

    def test_publish_then_index(self):
        info = self.publish(bundle_bytes())
        self.assertEqual((info["version"], info["tag"]), (1, "d-abc123defg"))
        published = (self.root / "out" / info["assets"][0]).read_bytes()
        r = read(published)
        self.assertTrue(r.ok)
        self.assertEqual((r.bundle.manifest.id, r.bundle.manifest.version), ("abc123defg", 1))
        idx = json.loads((self.cat / "index.json").read_text())
        e = idx["dashboards"][0]
        self.assertEqual((e["id"], e["version"]), ("abc123defg", 1))
        self.assertTrue(e["bundle"].endswith("/releases/download/d-abc123defg/abc123defg-v1.azomdash"))
        self.assertEqual(len(e["previews"]), 1)
        self.assertEqual(self.publish(bundle_bytes(root=dashboard(x=300)), owner=None)["version"], 2)

    def test_duplicates(self):
        self.publish(bundle_bytes())
        renamed = bundle_bytes(root=dashboard(name="Other"), manifest=azomdash.Manifest(name="Other"))
        v = self.check(renamed)
        self.assertEqual(v["duplicate"]["kind"], "published")
        self.assertFalse(v["ok"])
        self.assertEqual(self.check(bundle_bytes(), update_of="abc123defg")["duplicate"]["kind"], "unchanged")
        for edit in ({"name": "Other"}, {"author": "someone"}, {"description": "new"}, {"tags": ["gt3"]},
                     {"mappings": {"v1/gameData/Rpm": "[DataCorePlugin.GameData.Rpms] * 1"}}):
            edited = bundle_bytes(manifest=azomdash.Manifest(**{"name": "Test", **edit}))
            v = self.check(edited, update_of="abc123defg")
            self.assertTrue(v["ok"], (edit, v))
        changed = bundle_bytes(root=dashboard(x=300))
        self.assertIsNone(self.check(changed, update_of="abc123defg")["duplicate"])
        fp = self.check(changed)["fingerprint"]
        self.assertEqual(self.check(changed, pending=[{"sid": "s1", "fingerprint": fp}])["duplicate"]["kind"], "pending")

    def test_near_duplicate_is_flagged_not_refused(self):
        self.publish(bundle_bytes(root=dashboard(extra_nodes=20)))
        v = self.check(bundle_bytes(root=dashboard(extra_nodes=20, x=13)))
        self.assertTrue(v["ok"], v)
        self.assertEqual(v["similar"][0]["id"], "abc123defg")

    def test_factory(self):
        root = dashboard()
        fac = self.root / "factory" / "Core"
        fac.mkdir(parents=True)
        (fac / "Core.mzdash").write_text(json.dumps(root))
        catalog.main(["--catalog", str(self.cat), "factory", str(self.root / "factory")])
        self.assertEqual(self.check(bundle_bytes(root=root))["duplicate"]["kind"], "factory")

    def test_takedown_and_bad_ids(self):
        self.publish(bundle_bytes())
        catalog.takedown(self.cat, "abc123defg")
        self.assertEqual(json.loads((self.cat / "index.json").read_text())["dashboards"], [])
        with self.assertRaises(SystemExit):
            catalog.takedown(self.cat, "../../etc")
        with self.assertRaises(SystemExit):
            self.publish(bundle_bytes(), dash_id="x/../y")
        with self.assertRaises(SystemExit):
            self.publish(bundle_bytes(), dash_id="newone1234", owner="not-a-hash")


if __name__ == "__main__":
    unittest.main()
