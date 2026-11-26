# SSC device data

The device data set of [Server Security Center](https://serversecuritycenter.com) (SSC): vulnerability facts for NAS
systems, taken from the vendors' public security advisories. It covers Synology (DSM, SRM, BeeStation OS, their
packages) and QNAP (QTS, QuTS hero, QuTScloud, their apps). Printers and routers come later.

The SSC app downloads the same signed files on every installation and matches each device on the user's own
computer. No request names a device, a model or a firmware version, so the host never learns what anyone runs.

## What is published

`https://data.serversecuritycenter.com/v1/`

| Path | What | Cached |
|---|---|---|
| `current.json` | `{"manifest": "<manifest JSON>", "minisig": "<signature>"}`: the manifest and its signature in one object | 60 s / 300 s at the edge |
| `manifests/<seq>.json` and `.minisig` | each manifest, for checking by hand | immutable |
| `shards/nas-<seq>.json.zst` | the advisories, zstd-compressed JSON | immutable |

The manifest names each shard's size and SHA-256 and each source's last complete fetch. It carries a `seq` and a
`not_after`:

- `seq` is higher than that of any manifest published before.
- `not_after` lies 72 hours after the manifest was made.

A reader refuses a manifest whose `seq` is lower than one it has seen, or that has expired. An old or replayed data
set therefore fails as "data too old" and never gives a clean result.

## The data

One entry per advisory: the vendor's id, its dates, its severity, the CVE ids, a link to the advisory, and one row
per product line it names. Each row holds:

- the product (`synology/dsm`, `synology/pkg/synology-photos`, `qnap/qts`, `qnap/qpkg/notes-station-3`, …);
- the versions it speaks of: a line (`7.2.2`), "and earlier", "or above", a span, or all versions;
- what it says: fixed in a version, fixed by the system's upgrade, no fix yet, or not affected;
- where the advisory says so, the hardware model and the system an app runs on.

Only these facts are kept. No advisory text is copied. The data is not endorsed by the vendors. Vendor advisories
list what is fixed, not everything that is known, so a device matched only against them is never shown as "all
clear".

`data/` holds the facts as one JSON file per advisory, and its history is the data's history. `reports/` lists what
the parsers left out: rows they did not understand, and advisories that name no product in a form they read.

## How it is built

`.github/workflows/mirror.yml` runs every 6 hours, and Sunday's first run reads every page again.

1. **fetch** reads Synology's RSS feed and QNAP's advisory list, then the pages of new, revised, open and recent
   advisories. It makes at most one request every 1.5 s per host and holds no secret.
2. **publish** takes only the JSON and Markdown files the fetch job hands on, and rebuilds the data set from them with
   the checks every reader applies. It stops if the data set would lose more than 10 % of its advisories. Then it
   signs the manifest, uploads the shard and then `current.json`, reads `current.json` back as a reader would, and
   commits `data/` and `reports/`.

A source that fails keeps its last facts, and the manifest gives that source's age. A failed run opens an issue.

## Checking it by hand

```sh
curl -s https://data.serversecuritycenter.com/v1/current.json > current.json
cargo run -q -p ssc-device-data-pipeline -- check current.json
```

Or with minisign alone, using the published copy of a manifest:

```sh
minisign -V -p keys/mirror-current.pub -m <seq>.json -x <seq>.json.minisig
```

## Working on it

```sh
cargo test --workspace
target/release/mirror fetch                     # data/, reports/, out/sources.json (asks the vendors)
target/release/mirror build --first             # out/manifest.json and the shard, unsigned
target/release/mirror assess synology/dsm 7.2.2-72806-3
```

- `crates/data` (`ssc-device-data`): the model, the version orders, the signature check and the matching. The app
  uses this same crate.
- `crates/pipeline` (`mirror`): the fetchers, the parsers and the publisher.

Parser tests use made-up pages that have the vendors' structure but none of their text.
