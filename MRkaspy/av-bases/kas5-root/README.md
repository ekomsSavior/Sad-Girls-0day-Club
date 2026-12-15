# kas5-root — The Root AV Database (raw .keb fleet)

> Added 2026-08-27 · Source: public update server `downloads.upd.kaspersky.com`
> (`/updates/kas5/4/` SrvPath) · TLP:AMBER · READ-ONLY fetches

## What this is

The **raw, un-decoded kas5 stream** — the "root" AV engine database family that
everything else in the update plane builds on. Previously only present in this
repo as *decoded* artifacts (`.gsg` engine DBs, `.txt` dumps). This directory
holds the original `.keb` containers exactly as served:

- `kebase1..13.keb` — Kaspersky Engine base packs (the `GSG` engine roots)
- `kelexbase.keb` — lexical base
- `keNNN_XXXX.keb` — engine component packs (272 total entries in stream)
- `data.set.keb` / `data.set.idn.keb` / `data.check.keb` — root data + integrity check
- `kemcflt*.keb`, `kedd-*.keb` — engine filters / deltas

All 269 files fetched live 2026-08-27, HTTP 200, 17.9 MB. The container format is
the known **SQZE** (24B header, `f5 fa ff f6` keystream constant @0x1A, custom
LZ77) — decoders in the workspace tooling (`sqze_unpack.py`, `sqze_emu.py`).

## Manifest + integrity

- `kas5-meta-2026-08-27.xml` — live meta manifest (Date=`27082026 2212`),
  contains the **DSKM/DSKM2 hash columns for every file** in the stream.
- **DSKM2 ≠ SHA-256 — re-confirmed live on all 269 files** (0/269 match).
  The digest is keyed/derived; the `.pbv` key bundle (`%DSKM%`) is the prime
  key-material candidate. Open item, unchanged.

## The stream-root vs SrvPath split (server-side note)

The kas5 `.keb` files are served under the **SrvPath** (`/updates/kas5/4/`).
Attempts to fetch the same files at the **stream root** (`/updates/kas5/*.keb`)
return 404 from every node in the CDN pool (37.203.128.10, 37.203.129.5,
209.51.171.230, 91.198.230.5, 4.28.136.38, all `s00-19.upd`, `p00-19.upd`,
plus ~10 Tor exit circuits). A 2026-08-23 observation from a Tor-side vantage
saw a **root copy of kebase1.keb (8,286 B) that differs from the /4/ copy
(6,774 B)** — a node-skew / dual-format serving data point. Not reproducible
from this vantage as of 2026-08-27; documented, not exploited.

## Why this matters for the server-side hunt

The root DB is the trust anchor of the whole client update chain:
- Its integrity is enforced by the DSKM/DSKM2 scheme we still can't derive —
  a break there = update forgery (server-side impact).
- The `kebase*.gsg` engine data (decoded elsewhere in `av-bases/gsg-decoded/`)
  is what the client runs against file/URL verdicts — the same logic the KSN
  cloud serves. Raw + decoded side-by-side closes the container→engine gap.
- `data.check.keb` rotates daily (8,481 B → 8,427 B across 2026-08-23→27) while
  `kas5-1901g.xml` froze at 2019-09-12 — generation manifests freeze while meta
  stays hot; the live channel is `kas5-meta.xml`.

## Files

- 269 × `.keb` — raw SQZE containers (17.9 MB)
- `kas5-meta-2026-08-27.xml` — live manifest w/ DSKM/DSKM2 columns
- `README.md` — this file

Fetch manifest (`/updates/kas5/4/` listing → 269 `.keb`, all 200):
- Stream-root variant: 404 from all tested vantages (node-skew, see above)
