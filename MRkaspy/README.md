# MRkaspy — Decompressed & Organized Kaspersky Database Data

## LONG LIVE NIGHTMARE ECLIPSE 
<img width="888" height="849" alt="MRkaspy" src="https://github.com/user-attachments/assets/12bb8a39-d41e-430a-b621-d4416ba04c30" />


Complete decompressed dump of the Kaspersky update-plane databases (public update server `downloads.upd.kaspersky.com/updates`), decoded with codecs reverse-engineered from `libupdater_facade.so` (KESL 11.2.2):

- **SQZE** — custom LZ77 container (24B header + bitstream) → XOR-0xB3 `FILE` container
- **KLZ/KLZF** — raw LZMA1 (no props/EOS, dict = unpacked size)
- **UPDS** — 12B header + gzip → KDC1
- **VLN2** — header + embedded SQLite
- **KDC1** — 3 variants mapped (AV MANR/FR3A, vuln delta DFlV/SFlV/nIlV/tSlV+ol1B, encoded v0x000a0100)

## Structure

```
MRkaspy/
├── fleet-decoded/        # 17,814 decoded files from 84 branches (the full fleet)
│   ├── kcsjdb/           #   6,071 Java supply-chain artifact DBs (CSV)
│   ├── aptsb/            #   4,788 APT signature bases (KDC1 v0x000a0100)
│   ├── kip/              #   device-type + dictionary DBs + industrial platform libs
│   ├── vlns3/ vlns3kart/ #   patch-detection VDB zips (DetectFile.data.xml)
│   ├── vmd/              #   vuln-management KDC1s
│   ├── apud/ apu/        #   URL-filter UFDB DBs
│   ├── pas5/             #   anti-spam Lua rule engine + GSG
│   ├── pcsk/ vkc/ parctl/#   parental control (ESRB/PEGI ratings)
│   ├── casb/ casbe/      #   cloud-app catalog + engine XML
│   ├── vlns/ vlns2/      #   vulnerability DBs (UPDS→KDC1 + VLN2 SQLite)
│   ├── wcat/ wf/ wcc/ wcce/ wfsde/ wfd/   # URL categorization + NN weights
│   ├── adb/              #   anti-banner (UPDS→KDC1)
│   ├── hips/ hipsdb/ ictrl/ # HIPS rules (KLZ→XML + intctrl.kdc)
│   ├── apsig/            #   phishing signature DBs (JSON + esm)
│   ├── kata/             #   anti-APT ML base (PE)
│   ├── geoip/            #   GeoIP binary
│   ├── kiscfg/ si/ dse/ ws/ offcomp/ sco/ ktp/ kfpe/ wa/  # configs + schemas
│   ├── uds/ udsfw/       #   UDS reputation (KSRL/KSHA)
│   ├── cdb2/ hdhm/ kleaner/ ocr/ mpm/ dnscln/ dduc/ ...   # certs, device, cleaner, OCR, patch mgmt
│   └── ...               # all 84 branches
├── av-bases/             # AV signature DBs (3 architectures) + engines + KSN configs
│   ├── kdb-i386/ kdb-x64/ kdb-arm64/   # unpacked KDC1 signature DBs
│   ├── lua-rules/        #   AV rule engine scripts (66 files)
│   ├── gsg-engines/ gsg-decoded/       # FSH1 container engines
│   ├── ksn-configs/      #   168 KSN cloud configs (routes, PKI, endpoints)
│   ├── blocklists/       #   plaintext domain/IP reputation lists (daily)
│   ├── xml-configs/      #   stevset/ksde configs
│   ├── klz-decoded/ mft-decoded/ manifests/
├── original-dump/        # early campaign dumps (signatures, decoded, extracted)
├── manifests/            # integrity + decode inventories
│   ├── complete-branch-inventory.json   # 118 branches / 23,026 files w/ SHA-256 (DSKM2)
│   ├── fleet-decode-manifest.json       # 17,595-entry decode manifest
│   ├── decoded-inventory.json           # 8,192 decoded files + sizes
│   └── aptsb-kdc1-summary.json          # 4,788-file KDC1 parse summary
└── README.md
```

## Highlights

- **635,979 CVEs** in `fleet-decoded/vlns2/vlns2.sqlite` (VLN2 → SQLite, full patch/vuln detection DB)
- **KSN cloud configs**: all 18 geo service hosts, 23 service IDs, verdict PKI (RSA-2048 keyId 37, KSN Root/Issuer CA)
- **Updater DGA config** (`fleet-decoded/upd/updcfg_rsa.xml`): seed, 1000-word dictionary, TLDs, TTL
- **Update verification key** (`fleet-decoded/upd/uaspubkeys.dat`): CAPI RSA1, 1024-bit e=0x10001
- **HIPS ruleset** plaintext XML, **Web-Filter neural nets** (APFm .neuro), **phishing sig DB** with homoglyph maps
- ESRB/PEGI ratings for 9,147 apps; USB device control SQLite; cert thumbprint DBs

## Format keys

| Magic | Format | Decoder |
|---|---|---|
| `SQZE` | custom LZ77 → XOR 0xB3 FILE | scripts in saviorSEC/KASPERSKY (`sqze_unpack.py`, `sqze_extract.py`) |
| `KLZF` | raw LZMA1 | `klz_unpack.py` |
| `KDC1` | engine DB (3 variants) | `kdc1_struct.py` |
| `UPDS` | gzip wrapper → KDC1 | gzip (wbits=31) @0x0C |
| `VLN2` | SQLite@0x1C | sqlite3 |
| `KSRL` | 16B hdr + count×9B 72-bit hash records | — |
| `KLBL` | dated blocklist container (payload codec TBD) | — |
| `KSHA` | 32B prefix + ciphertext (TBD) | — |
| `UFDB` | URL-filter section table | — |
| `ESM` | plain XML | — |
| `VDB` | ZIP of DetectFile.data.xml | — |

## Source

- Server: `http://downloads.upd.kaspersky.com/updates/` (132 branches, 17,595 DB files, 1.7GB raw)
- All files SHA-256 verifiable via `manifests/complete-branch-inventory.json`
- Raw (unmodified) fleet + RE writeups + bypass suite: **saviorSEC/KASPERSKY**
.

<img width="946" height="2048" alt="IMG_6520-1" src="https://github.com/user-attachments/assets/1be0fddc-989b-40c5-bbb1-a358c2a2cffc" />
