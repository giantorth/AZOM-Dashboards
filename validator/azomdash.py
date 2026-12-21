"""The .azomdash format: reader, validator, device labels and duplicate fingerprints.

The rules mirror the AZOM plugin's own reader (giantorth/AZOM: UI/DashboardShare/
ShareBundleFormat.cs, ShareFormulaPolicy.cs, DashboardDisplayInfo.cs). A bundle the
plugin exports must pass here, and anything refused here is refused there; change
both together. The spec is docs/dashboard-sharing.md in the plugin repo.

Standard library only, so the catalog workflow needs no installs.
"""

from __future__ import annotations

import hashlib
import io
import json
import re
import unicodedata
import zipfile
from dataclasses import dataclass, field

FORMAT_VERSION = 1
EXTENSION = ".azomdash"

MANIFEST_PATH = "manifest.json"
MZDASH_PATH = "dashboard/dashboard.mzdash"
IMAGE_DIR = "dashboard/Resource/MD5/"

MAX_BUNDLE_BYTES = 10 * 1024 * 1024
MAX_EXPANDED_BYTES = 40 * 1024 * 1024
MAX_ENTRIES = 512
MAX_MANIFEST_BYTES = 256 * 1024
MAX_MZDASH_BYTES = 8 * 1024 * 1024
MAX_IMAGE_BYTES = 4 * 1024 * 1024
MAX_PREVIEW_BYTES = 1024 * 1024
MAX_PREVIEWS = 16
MAX_NAME_LENGTH = 64
MAX_AUTHOR_LENGTH = 64
MAX_DESCRIPTION_LENGTH = 2000
MAX_TAGS = 8
MAX_TAG_LENGTH = 32
# The largest dashboard a wheel has been shown to run (DjsonConverter.DefaultMaxNodes);
# one ten times the size locked a wheel's firmware.
MAX_NODES = 817
MAX_ELEMENT_ID = 9999
MAX_FORMULA_LENGTH = 1024

LICENSES = ("CC-BY-4.0", "CC-BY-SA-4.0", "CC-BY-NC-4.0", "CC-BY-NC-SA-4.0", "CC0-1.0")

_PREVIEW_RE = re.compile(r"^dashboard/([1-9][0-9]?)\.png$")
_IMAGE_RE = re.compile(r"^dashboard/Resource/MD5/([0-9a-f]{32})\.(png|jpg|jpeg|bmp|gif)$")
_ID_RE = re.compile(r"^[A-Za-z0-9-]{1,40}$")
_DIRS = {"dashboard/", "dashboard/Resource/", IMAGE_DIR}
_RESERVED = {"CON", "PRN", "AUX", "NUL"} | {f"COM{i}" for i in range(1, 10)} | {f"LPT{i}" for i in range(1, 10)}

# DashboardProfileStore.TelemetryGetRegex / RawUrlRegex and DashboardImageResolver.
_TELEMETRY_GET_RE = re.compile(r"""Telemetry\.get\(\\?["'](v1/gameData/[^"'\\]+)\\?["']\)""")
_RAW_URL_RE = re.compile(r"v1/gameData/[A-Za-z0-9_&=]+(?:/[A-Za-z0-9_&=]+)*")
_IMAGE_REF_RE = re.compile(r"MD5[/\\]([0-9a-fA-F]{32})\.(png|jpg|jpeg|bmp|gif)", re.IGNORECASE)
_LEGACY_PREFIX_RE = re.compile(re.escape("MozaPlugin.AZOM."), re.IGNORECASE)

# Problem codes: the same names as the plugin's ShareProblemCode.
ERRORS = (
    "NotBundle", "TooLarge", "NewerFormat", "BadEntry", "BadManifest", "BadName", "BadField",
    "BadLicense", "BadMzdash", "TooManyNodes", "ImageMissing", "ImageExtra", "ImageBad",
    "PreviewBad", "MappingRejected",
)
WARNINGS = ("UnknownChannels",)


@dataclass
class Problem:
    code: str
    args: tuple = ()

    @property
    def is_error(self) -> bool:
        return self.code not in WARNINGS

    def __str__(self) -> str:
        return f"{self.code}({', '.join(map(str, self.args))})" if self.args else self.code

    def to_json(self) -> dict:
        return {"code": self.code, "args": list(self.args)}


# ── Catalog inputs (from the plugin repo) ────────────────────────────────────

class Channels:
    """Data/Telemetry.json: the channels the plugin feeds without a mapping."""

    def __init__(self, telemetry_json: dict):
        self._known = {s["url"].lower() for s in telemetry_json.get("sectors", []) if s.get("url")}

    def is_known(self, url: str) -> bool:
        return url.lower() in self._known


class Displays:
    """Data/DjsonDisplayMap.json: canvas and outline per display productType."""

    def __init__(self, display_map: dict):
        self._by_type: dict[str, dict] = {}
        for name, entry in (display_map.get("displays") or {}).items():
            w, h = int(entry.get("width") or 0), int(entry.get("height") or 0)
            if w > 0 and h > 0:
                self._by_type[name.lower()] = {
                    "type": name, "width": w, "height": h,
                    "shape": entry.get("shape") or "", "note": entry.get("note") or "",
                }

    def get(self, product_type: str | None) -> dict | None:
        return self._by_type.get((product_type or "").strip().lower())

    def all(self) -> list[dict]:
        return sorted(self._by_type.values(), key=lambda d: d["type"].lower())


def referenced_channels(text: str) -> list[str]:
    """Channel URLs the mzdash text references, in discovery order, case-insensitively unique."""
    seen, out = set(), []
    for url in [m.group(1) for m in _TELEMETRY_GET_RE.finditer(text)] + [m.group(0) for m in _RAW_URL_RE.finditer(text)]:
        if url.lower() not in seen:
            seen.add(url.lower())
            out.append(url)
    return out


def referenced_images(text: str) -> list[tuple[str, str]]:
    """(hex, ext), lower-case, first spelling of each hex wins."""
    seen, out = set(), []
    for m in _IMAGE_REF_RE.finditer(text):
        hx = m.group(1).lower()
        if hx not in seen:
            seen.add(hx)
            out.append((hx, m.group(2).lower()))
    return out


# ── Text rules (.NET semantics) ──────────────────────────────────────────────

# .NET works on UTF-16 code units: a character outside the BMP is two surrogates,
# which are neither letters nor digits and count as two towards a length.

def _is_letter(c: str) -> bool:          # char.IsLetter
    return ord(c) <= 0xFFFF and unicodedata.category(c).startswith("L")


def _is_letter_or_digit(c: str) -> bool:  # char.IsLetterOrDigit
    return _is_letter(c) or (ord(c) <= 0xFFFF and unicodedata.category(c) == "Nd")


def _is_control(c: str) -> bool:         # char.IsControl
    return unicodedata.category(c) == "Cc"


def utf16_len(s: str) -> int:            # string.Length
    return len(s.encode("utf-16-le")) // 2


def safe_name(name: str) -> str:
    """MzdashWriter.SafeName."""
    kept = "".join(c for c in (name or "").strip() if _is_letter_or_digit(c) or c in " -_")
    kept = kept.strip()
    return kept if kept else "Converted"


def is_valid_name(name: str | None) -> bool:
    return (bool(name) and utf16_len(name) <= MAX_NAME_LENGTH and safe_name(name) == name
            and name.strip().upper() not in _RESERVED)


def normalize_tag(tag: str) -> str:
    out: list[str] = []
    for c in (tag or "").strip().lower():
        if _is_letter_or_digit(c):
            out.append(c)
        elif (c == "-" or c.isspace()) and out and out[-1] != "-":
            out.append("-")
    s = "".join(out).strip("-")
    return s[:MAX_TAG_LENGTH].rstrip("-") if utf16_len(s) > MAX_TAG_LENGTH else s


def normalize_property_names(text: str) -> str:
    return _LEGACY_PREFIX_RE.sub("AzomPlugin.", text)


# ── Formula policy (ShareFormulaPolicy) ──────────────────────────────────────

_ALLOWED_FUNCTIONS = frozenset("""
abs acos asin atan ceiling cos exp floor ieeeremainder log log10 max min pow round sign sin sqrt
tan truncate if in not and or
bestsectortime blink changed compareversions currentlapgetsectortime format getrpmtickvalue getvalue
inertia isdecreasing isincreasing isnull isplayer lastlapgetsectortime lcase left maximum minimum
padleft progress prop rand replace right scroll secondstotimespan sessionbestlapgetsectortime setvalue
tcase timesincelastevent timespantoseconds toshorttime ucase
activescreenname convertcelsiustouserpreferredunit convertkmhtouserpreferredunit
createthreecolorsgradient createtwocolorsgradient dashactioncount dashboardheight dashboardwidth
dashrenderareaheight dashrenderareawidth dashrenderhost getbestlapopponentleaderboardposition
getbestlapopponentleaderboardposition_playerclassonly getbestsplitleaderboardposition
getbestsplitleaderboardposition_playerclassonly getbestsplittime getbestsplittime_playerclassonly
getcontrolleraxis getcontrollerbuttonstate getcontrollername getcontrollerpid getdeviceaccessorycolor
getdevicebuttoncolor getdevicehardwareledcolor getdeviceinstanceid getdevicetelemetryledcolor
getdevicetypeid getdevicetypename getleaderboardcarclasscolor getleaderboardcarclasscount
getleaderboardcarclassname getleaderboardcarclassopponentscount getleaderboardcarclasstextcolor
getopponentleaderboardposition getopponentleaderboardposition_aheadbehind
getopponentleaderboardposition_aheadbehind_playerclassonly getopponentleaderboardposition_playerclassonly
getplayerleaderboardposition getsimucubeanaloginputstate getsimucubebuttonstate
getsimucubemultiswitchstate isbuttonpressed loopingtimer mapthreecolors maptwocolors repeatindex
rootdashboardscreenname widgetactioncount
""".split())

_BAD_CATEGORIES = {"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"}


def check_formula(formula: str | None) -> tuple[str, str]:
    """(verdict, detail): Allowed, Empty, TooLong, Javascript, Character or Function(name)."""
    if formula is None or not formula.strip():
        return "Empty", ""
    s = formula
    if utf16_len(s) > MAX_FORMULA_LENGTH:
        return "TooLong", ""
    for c in s:
        if c in "\r\n\t":
            continue
        # .NET sees a character outside the BMP as two surrogates and refuses them.
        if ord(c) > 0xFFFF or unicodedata.category(c) in _BAD_CATEGORIES:
            return "Character", ""
    if s.strip().lower().startswith("js:"):
        return "Javascript", ""

    i, n = 0, len(s)
    while i < n:
        c = s[i]
        if c == "'":
            i += 1
            while i < n:
                if s[i] == "\\":
                    i += 2
                    continue
                if s[i] == "'":
                    i += 1
                    break
                i += 1
        elif c == "[":
            close = s.find("]", i + 1)
            i = n if close < 0 else close + 1
        elif c in "\"`":
            return "Character", ""
        elif _is_letter(c) or c == "_":
            start = i
            while i < n and (_is_letter_or_digit(s[i]) or s[i] == "_"):
                i += 1
            k = i
            while k < n and s[k].isspace():
                k += 1
            if k < n and s[k] == "(":
                name = s[start:i]
                if not _is_allowed_function(name):
                    return "Function", name
        elif unicodedata.category(c) == "Nd":
            while i < n and (unicodedata.category(s[i]) == "Nd" or s[i] == "."):
                i += 1
        else:
            i += 1
    return "Allowed", ""


def _is_allowed_function(name: str) -> bool:
    if any(ord(c) > 0x7F for c in name):
        return False
    lower = name.lower()
    return lower in _ALLOWED_FUNCTIONS or (lower.startswith("driver") and len(lower) > len("driver"))


# ── Device labels (DashboardDisplayInfo) ─────────────────────────────────────

@dataclass
class DisplayInfo:
    width: int
    height: int
    targets: list[str]
    shape: str

    @property
    def has_canvas(self) -> bool:
        return self.width > 0 and self.height > 0

    def fit_for(self, product_type: str | None, displays: Displays) -> str:
        if not product_type or not product_type.strip():
            return "Unknown"
        if any(t.lower() == product_type.strip().lower() for t in self.targets):
            return "Exact"
        d = displays.get(product_type)
        if d is None or not self.has_canvas:
            return "Unknown"
        if d["width"] != self.width or d["height"] != self.height:
            return "Incompatible"
        return "Compatible" if not self.shape or d["shape"].lower() == self.shape.lower() else "Incompatible"

    def fits(self, displays: Displays) -> list[str]:
        """Every productType that takes the dashboard: its targets, then compatible known displays."""
        out = list(self.targets)
        for d in displays.all():
            if d["type"] not in out and self.fit_for(d["type"], displays) == "Compatible":
                out.append(d["type"])
        return out

    def to_json(self, displays: Displays) -> dict:
        return {"width": self.width, "height": self.height, "shape": self.shape,
                "targets": self.targets, "fits": self.fits(displays)}


def display_info(root: dict, displays: Displays) -> DisplayInfo:
    def size(node) -> tuple[int, int]:
        g = node.get("general") if isinstance(node, dict) else None
        if not isinstance(g, dict):
            return 0, 0
        return _as_int(g.get("width")), _as_int(g.get("height"))

    w, h = size(root)
    if (w <= 0 or h <= 0) and isinstance(root.get("children"), list):
        for c in root["children"]:
            if isinstance(c, dict):
                w, h = size(c)
                if w > 0 and h > 0:
                    break
    if w <= 0 or h <= 0:
        w = h = 0

    targets: list[str] = []
    window = root.get("window")
    infos = window.get("idealDeviceInfos") if isinstance(window, dict) else None
    if isinstance(infos, list):
        for info in infos:
            if not isinstance(info, dict) or not isinstance(info.get("productType"), str):
                continue
            t = info["productType"].strip()
            if not t or any(x.lower() == t.lower() for x in targets):
                continue
            d = displays.get(t)
            if d is not None and (d["width"] != w or d["height"] != h):
                continue
            targets.append(t)

    shapes = {displays.get(t)["shape"].lower() for t in targets if displays.get(t)}
    if not shapes:
        shapes = {d["shape"].lower() for d in displays.all() if d["width"] == w and d["height"] == h}
    shape = ""
    if len(shapes) == 1:
        lower = next(iter(shapes))
        shape = next((d["shape"] for d in displays.all() if d["shape"].lower() == lower), lower)
    return DisplayInfo(w, h, targets, shape)


def _is_int(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _as_int(v) -> int:
    """(int?) on a JSON number: integers as-is, floats rounded half-to-even."""
    if _is_int(v):
        return v
    if isinstance(v, float):
        return int(round(v))
    return 0


# ── The bundle ───────────────────────────────────────────────────────────────

@dataclass
class Manifest:
    format: int = FORMAT_VERSION
    id: str = ""
    version: int = 1
    name: str = ""
    author: str = ""
    description: str = ""
    tags: list[str] = field(default_factory=list)
    license: str = "CC-BY-4.0"
    mappings: dict[str, str] = field(default_factory=dict)

    def to_json_text(self) -> str:
        """Same field order and indenting as ShareManifest.ToJson."""
        doc = {
            "format": self.format, "id": self.id, "version": self.version, "name": self.name,
            "author": self.author, "description": self.description, "tags": list(self.tags),
            "license": self.license,
            "mappings": {k: self.mappings[k] for k in sorted(self.mappings, key=str.lower)},
        }
        return json.dumps(doc, indent=2, ensure_ascii=False)


@dataclass
class Bundle:
    manifest: Manifest
    mzdash: bytes
    images: list[tuple[str, str, bytes]]            # (hex, ext, data)
    previews: list[bytes]
    # Derived by validate().
    root: dict | None = None
    text: str = ""
    display: DisplayInfo | None = None
    channels: list[str] = field(default_factory=list)
    nodes: int = 0


@dataclass
class ReadResult:
    bundle: Bundle | None
    problems: list[Problem]
    sha256: str

    @property
    def ok(self) -> bool:
        return self.bundle is not None and not any(p.is_error for p in self.problems)


def read(data: bytes, channels: Channels, displays: Displays) -> ReadResult:
    problems: list[Problem] = []
    sha = hashlib.sha256(data).hexdigest()
    fail = lambda code, *args: ReadResult(None, problems + [Problem(code, args)], sha)  # noqa: E731

    if len(data) > MAX_BUNDLE_BYTES:
        return fail("TooLarge")
    if len(data) < 4 or data[:4] != b"PK\x03\x04":
        return fail("NotBundle")

    manifest_bytes = mzdash = None
    previews: dict[int, bytes] = {}
    images: list[tuple[str, str, bytes]] = []
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            infos = zf.infolist()
            if len(infos) > MAX_ENTRIES:
                return fail("NotBundle")
            seen: set[str] = set()
            expanded = 0
            for info in infos:
                path = info.filename
                if path.endswith("/") and info.file_size == 0 and path in _DIRS:
                    continue
                if path.lower() in seen:
                    return fail("BadEntry", path)
                seen.add(path.lower())

                pm = _PREVIEW_RE.match(path)
                if path == MANIFEST_PATH:
                    cap = MAX_MANIFEST_BYTES
                elif path == MZDASH_PATH:
                    cap = MAX_MZDASH_BYTES
                elif pm and int(pm.group(1)) <= MAX_PREVIEWS:
                    cap = MAX_PREVIEW_BYTES
                elif _IMAGE_RE.match(path):
                    cap = MAX_IMAGE_BYTES
                else:
                    return fail("BadEntry", path)

                # Bounded by what actually inflates, not by what the header claims.
                limit = min(cap, MAX_EXPANDED_BYTES - expanded)
                if info.file_size > limit:
                    return fail("TooLarge")
                with zf.open(info) as f:
                    blob = f.read(limit + 1)
                if len(blob) > limit:
                    return fail("TooLarge")
                expanded += len(blob)

                if path == MANIFEST_PATH:
                    manifest_bytes = blob
                elif path == MZDASH_PATH:
                    mzdash = blob
                elif pm:
                    previews[int(pm.group(1))] = blob
                else:
                    im = _IMAGE_RE.match(path)
                    images.append((im.group(1), im.group(2), blob))
    except (zipfile.BadZipFile, zipfile.LargeZipFile, NotImplementedError, OSError, ValueError, EOFError,
            RuntimeError):
        return fail("NotBundle")

    if manifest_bytes is None or mzdash is None:
        return fail("NotBundle")

    manifest, manifest_problem = parse_manifest(decode_text(manifest_bytes))
    if manifest is None:
        return ReadResult(None, problems + [manifest_problem], sha)
    manifest.mappings = {k: normalize_property_names(v) for k, v in manifest.mappings.items()}

    ordered = []
    for i in range(1, len(previews) + 1):
        if i not in previews:
            return fail("PreviewBad", str(i))
        ordered.append(previews[i])

    bundle = Bundle(manifest, mzdash, images, ordered)
    problems.extend(validate(bundle, channels, displays))
    return ReadResult(bundle, problems, sha)


def parse_manifest(text: str) -> tuple[Manifest | None, Problem | None]:
    """ShareManifest.FromJson: Newtonsoft keeps the last of exactly-repeated keys, and
    the plugin refuses mappings whose URLs differ only by case."""
    bad = (None, Problem("BadManifest"))
    try:
        o = json.loads(text)
    except (ValueError, RecursionError):
        return bad
    if not isinstance(o, dict) or not _is_int(o.get("format")):
        return bad
    if o["format"] > FORMAT_VERSION:
        return None, Problem("NewerFormat", (str(o["format"]),))

    def s(key, required):
        v = o.get(key)
        if v is None:
            return "" if not required else None
        return v if isinstance(v, str) else None

    m = Manifest(format=o["format"])
    vals = {k: s(k, k in ("name", "license")) for k in ("id", "name", "author", "description", "license")}
    if any(v is None for v in vals.values()):
        return bad
    m.id, m.name, m.author, m.description, m.license = (vals[k] for k in ("id", "name", "author", "description", "license"))
    if not _is_int(o.get("version")):
        return bad
    m.version = o["version"]
    # Present-but-null is refused, absent is fine — as `o["tags"] != null` reads it.
    if "tags" in o:
        tags = o["tags"]
        if not isinstance(tags, list) or any(not isinstance(t, str) for t in tags):
            return bad
        m.tags = list(tags)
    if "mappings" in o:
        mappings = o["mappings"]
        if not isinstance(mappings, dict) or any(not isinstance(v, str) for v in mappings.values()):
            return bad
        if len({k.lower() for k in mappings}) != len(mappings):
            return bad
        m.mappings = dict(mappings)
    return m, None


def validate(bundle: Bundle, channels: Channels, displays: Displays) -> list[Problem]:
    problems: list[Problem] = []
    _validate_manifest(bundle.manifest, problems)

    if not bundle.mzdash or len(bundle.mzdash) > MAX_MZDASH_BYTES:
        return problems + [Problem("BadMzdash")]
    text = decode_text(bundle.mzdash)
    try:
        root = json.loads(text)
    except (ValueError, RecursionError):
        return problems + [Problem("BadMzdash")]
    if not isinstance(root, dict):
        return problems + [Problem("BadMzdash")]

    nodes, ids_ok = count_nodes(root)
    info = display_info(root, displays)
    if root.get("type") != "Window.qml" or not _is_int(root.get("id")) or root["id"] != 0 \
            or not ids_ok or not info.has_canvas:
        return problems + [Problem("BadMzdash")]
    if nodes > MAX_NODES:
        problems.append(Problem("TooManyNodes", (str(nodes), str(MAX_NODES))))

    bundle.text, bundle.root, bundle.display, bundle.nodes = text, root, info, nodes

    wanted = {f"{hx}.{ext}" for hx, ext in referenced_images(text)}
    have = set()
    for hx, ext, data in bundle.images:
        name = f"{hx}.{ext}"
        have.add(name)
        if name not in wanted:
            problems.append(Problem("ImageExtra", (name,)))
        elif hashlib.md5(data).hexdigest() != hx or not is_supported_image(data):
            problems.append(Problem("ImageBad", (name,)))
    for name in sorted(wanted - have):
        problems.append(Problem("ImageMissing", (name,)))

    for i, p in enumerate(bundle.previews, 1):
        if not is_valid_preview(p, info):
            problems.append(Problem("PreviewBad", (str(i),)))

    refs = referenced_channels(text)
    bundle.channels = refs
    # A custom channel the bundle maps is fed through that mapping.
    mapped = {k.lower() for k in bundle.manifest.mappings}
    unknown = [u for u in refs if not channels.is_known(u) and u.lower() not in mapped]
    if unknown:
        problems.append(Problem("UnknownChannels", (", ".join(unknown),)))

    used = {u.lower() for u in refs}
    for url in sorted(bundle.manifest.mappings, key=str.lower):
        why, detail = check_mapping(url, bundle.manifest.mappings[url], used)
        if why:
            problems.append(Problem("MappingRejected", (url, why, detail)))
    return problems


def check_mapping(url: str, value: str, used: set[str]) -> tuple[str | None, str]:
    """Any channel the dashboard references may be mapped, Telemetry.json or custom."""
    if url.lower() not in used:
        return "NotUsed", ""
    verdict, detail = check_formula(value)
    return (None, "") if verdict == "Allowed" else (verdict, detail)


def _validate_manifest(m: Manifest, problems: list[Problem]) -> None:
    if m.format < 1 or m.version < 1 or (m.id and not _ID_RE.match(m.id)):
        problems.append(Problem("BadManifest"))
    if not is_valid_name(m.name):
        problems.append(Problem("BadName"))
    if utf16_len(m.author) > MAX_AUTHOR_LENGTH or any(_is_control(c) for c in m.author):
        problems.append(Problem("BadField", ("author",)))
    if utf16_len(m.description) > MAX_DESCRIPTION_LENGTH or any(_is_control(c) and c not in "\r\n" for c in m.description):
        problems.append(Problem("BadField", ("description",)))
    if (len(m.tags) > MAX_TAGS or any(not t or normalize_tag(t) != t for t in m.tags)
            or len(set(m.tags)) != len(m.tags)):
        problems.append(Problem("BadField", ("tags",)))
    if m.license not in LICENSES:
        problems.append(Problem("BadLicense", (m.license,)))


def count_nodes(root: dict) -> tuple[int, bool]:
    ids_ok, ids, count, stack = True, set(), 0, [root]
    while stack:
        node = stack.pop()
        count += 1
        v = node.get("id")
        if not _is_int(v) or v < 0 or v > MAX_ELEMENT_ID or v in ids:
            ids_ok = False
        else:
            ids.add(v)
        children = node.get("children")
        if isinstance(children, list):
            for c in children:
                if isinstance(c, dict):
                    stack.append(c)
                else:
                    ids_ok = False
    return count, ids_ok


_MAGIC = (b"\x89PNG", b"\xff\xd8\xff", b"BM", b"GIF8")


def is_supported_image(d: bytes) -> bool:
    return ((len(d) > 8 and d.startswith(_MAGIC[0])) or (len(d) > 3 and d.startswith(_MAGIC[1]))
            or (len(d) > 2 and d.startswith(_MAGIC[2])) or (len(d) > 4 and d.startswith(_MAGIC[3])))


def png_size(d: bytes) -> tuple[int, int] | None:
    if len(d) < 24 or not d.startswith(b"\x89PNG") or d[12:16] != b"IHDR":
        return None
    return int.from_bytes(d[16:20], "big"), int.from_bytes(d[20:24], "big")


def is_valid_preview(png: bytes, info: DisplayInfo) -> bool:
    size = png_size(png)
    return (len(png) <= MAX_PREVIEW_BYTES and size is not None and size[0] > 0 and size[1] > 0
            and size[0] <= info.width * 2 and size[1] <= info.height * 2)


def decode_text(data: bytes) -> str:
    """UTF-8 with the BOMs .NET's StreamReader honours."""
    for bom, enc in ((b"\xef\xbb\xbf", "utf-8"), (b"\xff\xfe\x00\x00", "utf-32-le"), (b"\x00\x00\xfe\xff", "utf-32-be"),
                     (b"\xff\xfe", "utf-16-le"), (b"\xfe\xff", "utf-16-be")):
        if data.startswith(bom):
            return data[len(bom):].decode(enc, errors="replace")
    return data.decode("utf-8", errors="replace")


def write(manifest: Manifest, mzdash: bytes, images: list[tuple[str, str, bytes]], previews: list[bytes]) -> bytes:
    """Same layout and entry order as ShareBundleFormat.Write."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        def add(path, data):
            info = zipfile.ZipInfo(path, date_time=(1980, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            zf.writestr(info, data)
        add(MANIFEST_PATH, manifest.to_json_text().encode("utf-8"))
        add(MZDASH_PATH, mzdash)
        for i, p in enumerate(previews, 1):
            add(f"dashboard/{i}.png", p)
        for hx, ext, data in sorted(images, key=lambda x: x[0]):
            add(f"{IMAGE_DIR}{hx}.{ext}", data)
    return buf.getvalue()


# ── Duplicate fingerprints ───────────────────────────────────────────────────

MINHASH_SIZE = 64
GRID = 8  # px: geometry is compared on an 8 px grid so a nudge doesn't hide a copy


def exact_fingerprint(root: dict, text: str) -> str:
    """Identity of the dashboard's content: the element tree with the fields a re-save
    or a rename changes dropped, plus the images it uses."""
    canon = json.loads(json.dumps(root))
    canon.pop("lastModified", None)
    canon.pop("name", None)
    if isinstance(canon.get("window"), dict):
        canon["window"].pop("GUID", None)
    body = json.dumps(canon, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    images = ",".join(sorted(hx for hx, _ in referenced_images(text)))
    return hashlib.sha256((body + "\n" + images).encode("utf-8")).hexdigest()


def _shingles(root: dict) -> set[str]:
    out, stack = set(), [root]
    while stack:
        node = stack.pop()
        g = node.get("general") if isinstance(node.get("general"), dict) else {}
        geom = [round(g.get(k)) // GRID if isinstance(g.get(k), (int, float)) and not isinstance(g.get(k), bool) else -1
                for k in ("x", "y", "width", "height")]
        own = {k: v for k, v in node.items() if k != "children"}
        urls = sorted({u.lower() for u in referenced_channels(json.dumps(own))})
        out.add(f"{node.get('type')}|{geom}|{','.join(urls)}")
        for c in node.get("children") or []:
            if isinstance(c, dict):
                stack.append(c)
    return out


def minhash(root: dict) -> list[str]:
    shingles = _shingles(root)
    sig = []
    for i in range(MINHASH_SIZE):
        best = min((int.from_bytes(hashlib.sha1(f"{i}:{s}".encode()).digest()[:8], "big") for s in shingles),
                   default=0)
        sig.append(f"{best:016x}")
    return sig


def structural_similarity(a: list[str], b: list[str]) -> float:
    if not a or not b or len(a) != len(b):
        return 0.0
    return sum(1 for x, y in zip(a, b) if x == y) / len(a)


def image_similarity(a: list[str], b: list[str]) -> tuple[float, int]:
    sa, sb = set(a), set(b)
    shared = len(sa & sb)
    union = len(sa | sb)
    return (shared / union if union else 0.0), shared


def screen(bundle: Bundle) -> dict:
    """What duplicate screening compares, for one validated bundle."""
    return {
        "fingerprint": exact_fingerprint(bundle.root, bundle.text),
        "images": sorted(hx for hx, _ in referenced_images(bundle.text)),
        "minhash": minhash(bundle.root),
    }


# ── Mapping requirements ─────────────────────────────────────────────────────

_BRACKETED = re.compile(r"\[([^\]]+)\]")
_EXPRESSION_CHARS = set("[]+*/%()<>=!&|?,'")


def property_roots(values) -> list[str]:
    """Plugins the mappings read from: the first segment of every dotted property."""
    roots: list[str] = []
    for v in values:
        if not v or not v.strip():
            continue
        if v.strip().lower().startswith("js:") or any(c in _EXPRESSION_CHARS for c in v):
            props = _BRACKETED.findall(v)
        else:
            props = [v.strip()]
        for p in props:
            if "." in p:
                root = p.split(".", 1)[0].strip()
                if root and root not in roots:
                    roots.append(root)
    return roots
