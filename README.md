# AZOM Dashboards

Shared dashboards for MOZA wheel and dash displays, installed from the
[AZOM](https://github.com/giantorth/AZOM) SimHub plugin's **Browse** window. Each one is a
`.azomdash` bundle: the dashboard, its images and previews, and the channel mappings that
make it work.

## How a dashboard gets here

1. An author shares it from the plugin. It goes to a submission queue, not to this repo.
2. The `share` workflow validates it and screens it for duplicates:
   - the `.azomdash` spec: allowed files, sizes, element count, images that match their hashes
   - channel mappings may only use property paths or allowlisted NCalc functions — no
     JavaScript, no file, network, HID or action functions
   - exact copies of published, queued or factory (PitHouse) dashboards are refused;
     near-copies are flagged for review
3. A maintainer reviews and approves it.
4. The workflow publishes it: the bundle and previews become assets of the release
   `d-<id>`, and `dashboards/<id>.json` and `index.json` are updated.

Nothing reaches this repo without approval. Authors can update or withdraw their own
dashboards from the plugin.

## Layout

| Path | |
|---|---|
| `index.json` | what the plugin's Browse window reads; generated |
| `dashboards/<id>.json` | every version of one dashboard: manifest, device labels, fingerprints, assets |
| `factory-fingerprints.json` | hashes of PitHouse's factory dashboards (no MOZA content) |
| `validator/` | the spec checks (`azomdash.py`), the catalog tool (`catalog.py`) and their tests |
| `.github/workflows/share.yml` | validate / publish / takedown, driven by the share service |

Device labels: each entry lists the displays it was made for (`targets`) and every display
it fits as-is (`fits`: same canvas and outline). FSR V2 and ESSENZA SCV12 are both 847×480 but
differently shaped, so size alone is not enough.

## Licensing

Every dashboard here is shared under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/):
anyone may use and modify it with credit to its author. Authors agree to that when they
share. The validator and workflows are GPL-3.0, like AZOM.

## Development

```bash
python3 -m unittest discover validator -v
python3 validator/catalog.py fetch-data --ref main --out /tmp/data
python3 validator/catalog.py check some.azomdash --data /tmp/data
```

The rules mirror the plugin's reader (`UI/DashboardShare/` in AZOM); change both together.
