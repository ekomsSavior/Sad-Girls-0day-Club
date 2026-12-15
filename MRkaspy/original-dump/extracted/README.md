# KAS5 engine component manifest (data.set) — extracted from data.set.keb

## Component types (from `data.set`)

| Prefix | Meaning | Files |
|---|---|---|
| `uds` | Update service modules | keuds1.keb, keuds2.keb |
| `cfb` | Config blocks | kemcflt00-07.keb, kemcfltu.keb, kesht.keb, keupd_terms-full.keb, kedd-*.keb, keds-*.keb |
| `lua` | **Lua rule scripts** | ke000..ke985 (70+ files: config, dmarc, common, release, url, tld, JSON, gtld, constants, functions, conditions, macroconditions, hdr_only) |
| `gsg` | Binary engine DBs | kebase1-13.keb, kelexbase.keb (full) |
| `shikari_rules` | Shikari (machine-learning?) rules | keshr.keb |
| `bip` | **IP blocklists (daily)** | keiprbl-dyn-0..15.keb, keiprbl-xbl-*.keb (260524260823), keiprbl-20-*.keb, keiprbl-pbl.keb |
| `bdn` | **Domain blocklists** | kedomrbl-dbl.keb, kedomrbl-sget.keb |
| `mbs` | Stamp | stamp.mbs |

## KSN cloud endpoints (from kc_ess22.xml)

| serviceId | Host | Port |
|---|---|---|
| F (file) | ksn-crypto-file-geo.kaspersky-labs.com | 443 |
| V (verdict) | ksn-crypto-verdict-geo.kaspersky-labs.com | 443 |
| S (stat) | ksn-crypto-a-stat-geo.kaspersky-labs.com | 443 |
| Z | ksn-crypto-a-stat-geo.kaspersky-labs.com | 443 |

## Engine build metadata (from 003_release.lua)

```
BUILD_NUMBER = "116"
BUILD_ID     = "0.3.116"
GIT_COMMIT   = "e16f906af7c720a8bd440e8c76eb19faffaac9ce"
GIT_BRANCH   = "refs/heads/master"
```
