#!/usr/bin/env python3
"""Catalog operations the share workflow runs.

    catalog.py fetch-data --ref main --out DIR       Telemetry.json + DjsonDisplayMap.json from the plugin repo
    catalog.py check BUNDLE --data DIR [--pending FILE] [--update-of ID] [--images DIR]
                                                     validate + duplicate screen; verdict JSON on stdout;
                                                     a passing bundle's images (previews + resources) to DIR
    catalog.py publish BUNDLE --data DIR --id ID [--owner-hash H] --out DIR
                                                     next version: release assets in DIR, metadata + index updated
    catalog.py takedown ID                           withdraw: metadata + index updated
    catalog.py index                                 rebuild index.json from dashboards/*.json
    catalog.py factory DIR                           fingerprint PitHouse's factory dashboards (hashes only)

The catalog is the repo itself: dashboards/<id>.json per dashboard, index.json for
the plugin, factory-fingerprints.json. Bundles and previews are release assets
(release `d-<id>`), never commits.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import azomdash  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
PLUGIN_REPO = "giantorth/AZOM"
DATA_FILES = ("Telemetry.json", "DjsonDisplayMap.json")

# Duplicate screening thresholds.
NEAR_STRUCTURE = 0.80        # share of matching MinHash slots
NEAR_IMAGES = 0.60           # Jaccard of the image-hash sets ...
NEAR_IMAGES_MIN_SHARED = 2   # ... over at least this many shared images
NEAR_FACTORY_STRUCTURE = 0.90

# What the plugin's export dialog has the author agree to; every catalog dashboard carries it.
LICENSE = "CC-BY-4.0"

# Ids and owner hashes arrive in workflow payloads and become file names: never trusted.
DASH_ID_RE = re.compile(r"^[a-z0-9]{6,32}$")
OWNER_HASH_RE = re.compile(r"^[0-9a-f]{64}$")


def require_id(dash_id: str) -> str:
    if not DASH_ID_RE.match(dash_id or ""):
        raise SystemExit(f"bad dashboard id: {dash_id!r}")
    return dash_id

# Maintainer-facing text for the review ping.
TEXT = {
    "NotBundle": "not a valid .azomdash file",
    "TooLarge": "the file, or something in it, is over the size limits",
    "NewerFormat": "made by a newer AZOM (bundle format {0})",
    "BadEntry": "unexpected file in the bundle: {0}",
    "BadManifest": "manifest.json is damaged",
    "BadName": "name must be 1-64 letters, digits, spaces, - or _",
    "BadField": "{0} is too long or has characters that aren't allowed",
    "BadLicense": "unsupported license: {0}",
    "BadMzdash": "the dashboard file is damaged or not a dashboard",
    "TooManyNodes": "{0} elements; the limit is {1}",
    "ImageMissing": "image not in the bundle: {0}",
    "ImageExtra": "image not used by the dashboard: {0}",
    "ImageBad": "image damaged or not a supported format: {0}",
    "PreviewBad": "preview {0} isn't a usable PNG",
    "MappingRejected": "mapping for {0}: {1} {2}",
    "UnknownChannels": "channels AZOM doesn't feed: {0}",
}


def now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def load_json(path: Path, default):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return default


def save_json(path: Path, doc) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def load_data(data_dir: Path) -> tuple[azomdash.Channels, azomdash.Displays]:
    return (azomdash.Channels(json.loads((data_dir / "Telemetry.json").read_text(encoding="utf-8-sig"))),
            azomdash.Displays(json.loads((data_dir / "DjsonDisplayMap.json").read_text(encoding="utf-8-sig"))))


def problem_text(p: azomdash.Problem) -> str:
    return TEXT.get(p.code, p.code).format(*p.args, "", "", "").strip()


def dashboards(catalog: Path) -> list[dict]:
    out = []
    for f in sorted((catalog / "dashboards").glob("*.json")):
        out.append(json.loads(f.read_text(encoding="utf-8")))
    return out


def latest(meta: dict) -> dict | None:
    return meta["versions"][-1] if meta.get("versions") else None


def repo_name() -> str:
    return os.environ.get("GITHUB_REPOSITORY") or "giantorth/AZOM-Dashboards"


def asset_url(dash_id: str, file: str) -> str:
    return f"https://github.com/{repo_name()}/releases/download/d-{dash_id}/{file}"


# ── commands ─────────────────────────────────────────────────────────────────

def cmd_fetch_data(args) -> int:
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    for name in DATA_FILES:
        url = f"https://raw.githubusercontent.com/{PLUGIN_REPO}/{args.ref}/Data/{name}"
        req = urllib.request.Request(url, headers={"User-Agent": "azom-dashboards-catalog"})
        with urllib.request.urlopen(req, timeout=60) as r:
            (out / name).write_bytes(r.read())
    return 0


def listing(m: azomdash.Manifest) -> dict:
    """The author-supplied fields kept per version; the fingerprint covers none of them."""
    return {"name": m.name, "author": m.author, "description": m.description, "tags": m.tags,
            "license": m.license, "mappings": m.mappings}


def check(bundle_bytes: bytes, catalog: Path, data: Path, pending: list[dict], update_of: str | None,
          images_out: Path | None = None) -> dict:
    channels, displays = load_data(data)
    result = azomdash.read(bundle_bytes, channels, displays)
    errors = [p for p in result.problems if p.is_error]
    verdict = {
        "ok": False,
        "sha256": result.sha256,
        "size": len(bundle_bytes),
        "errors": [{**p.to_json(), "text": problem_text(p)} for p in errors],
        "warnings": [{**p.to_json(), "text": problem_text(p)} for p in result.problems if not p.is_error],
        "duplicate": None,
        "similar": [],
    }
    b = result.bundle
    if b is None or b.root is None:
        return verdict

    m = b.manifest
    if m.license != LICENSE:
        p = azomdash.Problem("BadLicense", (m.license,))
        verdict["errors"].append({**p.to_json(), "text": problem_text(p)})
    shot = azomdash.screen(b)
    verdict.update({
        **listing(m), "requires": azomdash.property_roots(m.mappings.values()),
        "display": b.display.to_json(displays), "nodes": b.nodes, "channels": len(b.channels),
        "images": len(b.images), "previews": len(b.previews), "fingerprint": shot["fingerprint"],
    })

    duplicate = None
    for f in load_json(catalog / "factory-fingerprints.json", []):
        if f["fingerprint"] == shot["fingerprint"]:
            duplicate = {"kind": "factory", "name": f["name"]}
            break
        s = azomdash.structural_similarity(shot["minhash"], f.get("minhash") or [])
        if s >= NEAR_FACTORY_STRUCTURE:
            verdict["similar"].append({"factory": f["name"], "structure": round(s, 2)})

    for meta in dashboards(catalog):
        if meta.get("status") != "published":
            continue
        last = latest(meta)
        same_owner = update_of is not None and meta["id"] == update_of
        if duplicate is None:
            for v in meta["versions"]:
                if v["fingerprint"] != shot["fingerprint"]:
                    continue
                if not same_owner:
                    duplicate = {"kind": "published", "id": meta["id"], "name": last["manifest"]["name"]}
                elif v is last and listing(m) == last["manifest"]:
                    duplicate = {"kind": "unchanged", "id": meta["id"], "name": last["manifest"]["name"]}
                break
        if same_owner:
            continue
        screen = last.get("screen") or {}
        struct = azomdash.structural_similarity(shot["minhash"], screen.get("minhash") or [])
        img, shared = azomdash.image_similarity(shot["images"], screen.get("images") or [])
        if struct >= NEAR_STRUCTURE or (img >= NEAR_IMAGES and shared >= NEAR_IMAGES_MIN_SHARED):
            verdict["similar"].append({"id": meta["id"], "name": last["manifest"]["name"],
                                       "structure": round(struct, 2), "images": round(img, 2)})

    if duplicate is None:
        for p in pending:
            if p.get("fingerprint") == shot["fingerprint"]:
                duplicate = {"kind": "pending", "sid": p.get("sid", "")}
                break

    verdict["duplicate"] = duplicate
    verdict["ok"] = not verdict["errors"] and duplicate is None
    if verdict["ok"] and images_out is not None:
        write_review_images(b, images_out)
    return verdict


def write_review_images(b: azomdash.Bundle, out: Path) -> None:
    """Every image the bundle carries, for the maintainer to look at: `<n>.png` previews and
    `<md5>.<ext>` resources. A bundle that validates holds no other files."""
    out.mkdir(parents=True, exist_ok=True)
    for i, png in enumerate(b.previews, 1):
        (out / f"{i}.png").write_bytes(png)
    for hx, ext, data in b.images:
        (out / f"{hx}.{ext}").write_bytes(data)


def cmd_check(args) -> int:
    pending = json.loads(Path(args.pending).read_text(encoding="utf-8")) if args.pending else []
    verdict = check(Path(args.bundle).read_bytes(), Path(args.catalog), Path(args.data), pending, args.update_of,
                    Path(args.images) if args.images else None)
    print(json.dumps(verdict, indent=2, ensure_ascii=False))
    return 0


def publish(bundle_bytes: bytes, catalog: Path, data: Path, dash_id: str, owner_hash: str | None,
            out: Path) -> dict:
    require_id(dash_id)
    if owner_hash is not None and not OWNER_HASH_RE.match(owner_hash):
        raise SystemExit("publish: bad owner hash")
    channels, displays = load_data(data)
    result = azomdash.read(bundle_bytes, channels, displays)
    if not result.ok:
        raise SystemExit("publish: bundle does not validate: " + "; ".join(map(str, result.problems)))
    b = result.bundle

    meta_path = catalog / "dashboards" / f"{dash_id}.json"
    meta = load_json(meta_path, None)
    if meta is None:
        if not owner_hash:
            raise SystemExit(f"publish: {dash_id} is new and no --owner-hash was given")
        meta = {"id": dash_id, "ownerKeyHash": owner_hash, "status": "published", "created": now(),
                "updated": now(), "versions": []}
    version = (latest(meta) or {"version": 0})["version"] + 1

    # The published file carries its catalog identity, so an import can tell an
    # update of it from an unrelated dashboard of the same name.
    m = b.manifest
    m.id, m.version = dash_id, version
    published = azomdash.write(m, b.mzdash, b.images, b.previews)
    again = azomdash.read(published, channels, displays)
    if not again.ok:
        raise SystemExit("publish: rewritten bundle does not validate: " + "; ".join(map(str, again.problems)))

    out.mkdir(parents=True, exist_ok=True)
    bundle_file = f"{dash_id}-v{version}{azomdash.EXTENSION}"
    (out / bundle_file).write_bytes(published)
    preview_files = []
    for i, png in enumerate(b.previews, 1):
        name = f"{dash_id}-v{version}-{i}.png"
        (out / name).write_bytes(png)
        preview_files.append(name)

    shot = azomdash.screen(again.bundle)
    stamp = now()
    meta["versions"].append({
        "version": version,
        "published": stamp,
        "sha256": again.sha256,
        "size": len(published),
        "fingerprint": shot["fingerprint"],
        "screen": {"images": shot["images"], "minhash": shot["minhash"]},
        "manifest": listing(m),
        "display": again.bundle.display.to_json(displays),
        "nodes": again.bundle.nodes,
        "channels": len(again.bundle.channels),
        "requires": azomdash.property_roots(m.mappings.values()),
        "assets": {"bundle": bundle_file, "previews": preview_files},
    })
    meta["status"] = "published"
    meta["updated"] = stamp
    save_json(meta_path, meta)
    build_index(catalog)
    return {"id": dash_id, "version": version, "name": m.name, "tag": f"d-{dash_id}",
            "assets": [bundle_file] + preview_files}


def cmd_publish(args) -> int:
    info = publish(Path(args.bundle).read_bytes(), Path(args.catalog), Path(args.data), args.id,
                   args.owner_hash, Path(args.out))
    print(json.dumps(info, indent=2, ensure_ascii=False))
    return 0


def takedown(catalog: Path, dash_id: str) -> dict:
    require_id(dash_id)
    meta_path = catalog / "dashboards" / f"{dash_id}.json"
    meta = load_json(meta_path, None)
    if meta is None:
        raise SystemExit(f"takedown: no dashboard {dash_id}")
    meta["status"] = "withdrawn"
    meta["updated"] = now()
    save_json(meta_path, meta)
    build_index(catalog)
    return {"id": dash_id, "tag": f"d-{dash_id}"}


def cmd_takedown(args) -> int:
    print(json.dumps(takedown(Path(args.catalog), args.id), indent=2))
    return 0


def build_index(catalog: Path) -> dict:
    entries = []
    for meta in dashboards(catalog):
        last = latest(meta)
        if meta.get("status") != "published" or last is None:
            continue
        man = last["manifest"]
        entries.append({
            "id": meta["id"],
            "name": man["name"],
            "author": man["author"],
            "description": man["description"],
            "tags": man["tags"],
            "license": man["license"],
            "version": last["version"],
            "created": meta["created"],
            "updated": last["published"],
            "display": last["display"],
            "nodes": last["nodes"],
            "channels": last["channels"],
            "mappings": man["mappings"],
            "requires": last["requires"],
            "size": last["size"],
            "sha256": last["sha256"],
            "fingerprint": last["fingerprint"],
            "bundle": asset_url(meta["id"], last["assets"]["bundle"]),
            "previews": [asset_url(meta["id"], p) for p in last["assets"]["previews"]],
        })
    entries.sort(key=lambda e: e["updated"], reverse=True)
    index = {"format": 1, "generated": now(), "dashboards": entries}
    save_json(catalog / "index.json", index)
    return index


def cmd_index(args) -> int:
    idx = build_index(Path(args.catalog))
    print(f"{len(idx['dashboards'])} dashboards")
    return 0


def cmd_factory(args) -> int:
    out = []
    for f in sorted(Path(args.dir).rglob("*.mzdash")):
        text = azomdash.decode_text(f.read_bytes())
        try:
            root = json.loads(text)
        except ValueError:
            continue
        if not isinstance(root, dict):
            continue
        out.append({"name": f.stem, "fingerprint": azomdash.exact_fingerprint(root, text),
                    "minhash": azomdash.minhash(root)})
    save_json(Path(args.catalog) / "factory-fingerprints.json", out)
    print(f"{len(out)} factory dashboards fingerprinted")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--catalog", default=str(ROOT), help="catalog repo root (default: this repo)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("fetch-data")
    p.add_argument("--ref", default="main")
    p.add_argument("--out", required=True)
    p.set_defaults(fn=cmd_fetch_data)

    p = sub.add_parser("check")
    p.add_argument("bundle")
    p.add_argument("--data", required=True)
    p.add_argument("--pending")
    p.add_argument("--update-of")
    p.add_argument("--images", help="write a passing bundle's images here, for review")
    p.set_defaults(fn=cmd_check)

    p = sub.add_parser("publish")
    p.add_argument("bundle")
    p.add_argument("--data", required=True)
    p.add_argument("--id", required=True)
    p.add_argument("--owner-hash")
    p.add_argument("--out", required=True)
    p.set_defaults(fn=cmd_publish)

    p = sub.add_parser("takedown")
    p.add_argument("id")
    p.set_defaults(fn=cmd_takedown)

    p = sub.add_parser("index")
    p.set_defaults(fn=cmd_index)

    p = sub.add_parser("factory")
    p.add_argument("dir")
    p.set_defaults(fn=cmd_factory)

    args = ap.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    raise SystemExit(main())
