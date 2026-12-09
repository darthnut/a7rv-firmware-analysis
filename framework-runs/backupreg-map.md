# a7R V — Backup record format & the on-media store (backupreg-map)

Companion to `backup-map.md` (store model / cipher) and `backupmap-map.md` (the id registry
from the *client* side). This document resolves what was explicitly out of scope there: the
**daemon/kernel-side record format** and the **on-media `Backup.bin` layout**, by decompiling
the actual store implementation (`kmod/backup.ko`, Ghidra addresses) and verifying it against
the factory backup image shipped in the firmware extraction
(`0110_backup/SYSIPSX-DSLR/GL/CX89200_UC2.bin`, 2,372,469 B, magic `BK4`).

Everything below is backed by either a cited decompile of `backup.ko` or a byte-level
verification against the factory image. Inference beyond that is tagged **HYPOTHESIS**.
**No key material appears in this document** — and the security-relevant factory slots
(SecVault, SSH host key, slot 3) are verified **all-zero** in the shipped image, so their
sizes/offsets are safe to quote.

Binaries: `kmod/backup.ko` (Ghidra/REA decompile by address), `NsBkSet.elf` (cross-check of
the AP-list writer), factory image `CX89200_UC2.bin`. Tooling: Ghidra 12.2 via the REA CLI,
plus custom Python struct sweeps for byte verification.

---

## A. The store implementation — `backup.ko` decompiled

### A.1 `Data_init` @`0x104da0` — parsing the store header

- Magic at `param_1 + 0xc` is `"BK?"`: accepts `BK4` (→ format revision 4 via
  `Data_GetFormatRevision` @`0x104cc0`), also `BK3`/`BK2`.
- The factory image carries `BK4` at `+0xc` (bytes `42 4b 34 00`).
- Two parallel tables are derived from the header:
  - **sid table**: `base + 0x100`, one **6-byte entry per subsystem id**.
  - **record table**: `base + 0x100 + sid_count*6`, one **6-byte record per item slot**.
- `DAT_00111ca8 = base` — the store base is the single reference point for all payload
  addressing (see §A.3).

### A.2 `Data_SearchId(id)` @`0x104f60` — id → record slot

Decompiled (verbatim logic):

```c
n = hdr[0x10];                                   // sid capacity (819 in the factory image)
if ((id >> 16) >= n) return 0;
ent = sid_table + (id >> 16) * 6;                // 6-byte sid entry
if (u16@ent <= (id & 0xffff)) return 0;          // item index >= subsystem count -> absent
rec = rec_table + ((id & 0xffff) + i32@(ent + 2)) * 6;
if (i32@(rec + 2) == -1) return 0;               // absent/erased marker
return rec;
```

This is the daemon-side confirmation of the client-side id scheme recorded in
`backupmap-map.md` §A: **`id = subsystem << 16 | item`**, resolved by a two-level table
(sid entry → record slot). A `Temporary_Data_SearchId` variant exists @`0x105350`.

### A.3 `Data_PrintID` @`0x104fa0` — the record encoding (the key find)

`Data_PrintID` formats `"BackupID:%08x (SID:%03x)"` and resolves the payload. From its
branching, the **6-byte record** is:

```
byte 0      attr
byte 1      0
bytes 2-5   size_ofst (u32 LE)
byte 5      flag
```

and `size_ofst` is **tri-mode**, selected by its top byte `hi = size_ofst >> 24`
(all offsets relative to the store base):

| `hi`    | encoding                                          | payload location        |
|---------|---------------------------------------------------|-------------------------|
| `0x00`  | **vdata**: `u16 size` @off, `u16 max` @off+2     | data @ off+4            |
| `0xff`  | **fixed**: `u16 size` @off                       | data @ off+2            |
| other   | **literal**: raw bytes, no size prefix            | data @ off              |

- `size_ofst == 0xffffffff` → the record is **absent/erased** (also the `Data_SearchId`
  reject marker).
- `flag == 0xff` marks the security-relevant fixed records (see §C).

This is the first hard, daemon-code-backed definition of the on-media record format. The
client library only ever saw the 32-bit id; the size/offset split is a daemon-side detail.

### A.4 The kernel bulk-read path — `senser_cmd_backup_offset_access` @`0x10af88`

The senser-facing bulk reader (`Backup_get_datasize` / `Backup_read` /
`Backup_nread_ic_for_senser`, `backup_logrec "OFFSET_ACCESS"`; cmd `0x42` = interchip).
Confirmed to be the *transport* for senser reads, **not** the id→name mapping — the mapping
lives in the sid/record tables (§A.2) plus client-side caller context.

---

## B. The on-media store — `CX89200_UC2.bin` byte-verified

The factory backup image holds **two independent stores**, each with its own `BK4` header,
sid table, record table and data region:

| store | header offset | sid count | sid table | record table | present / erased slots |
|-------|---------------|-----------|-----------|--------------|------------------------|
| store1 (factory/secure) | `0x0` | 819 | `0x100` | `0x1432` | 27,799 present / 8,303 erased (36,102 slots) |
| store2 (runtime/config) | `0xEF000` | 819 | `0xEF100` | `0xF0432` | 22,265 present / 8,961 erased (31,226 slots) |

Header fields (store1, little-endian): `+0xc` magic `BK4`; `+0x10` sid count `0x333` (819);
`+0x20` additive checksum (see §B.2).

### B.1 Sid-set roles differ sharply

- **store1** carries every security-relevant sid: SecVault `0x2f9`/`0x2ec`, SSH `0x300`,
  GPS flag `0x2cf`, plus `0xa1` (GPS-infra), `0x7a`/`0x7b` (InfraInput/touch), `0xfa`
  (the `/dev/mem` carve-out), and the `BKID_*` config sids.
- **store2** carries none of those (its `0x2f9`/`0x2ec`/`0x300`/`0x2cf` counts are all 0);
  it is dominated by runtime config sids — `0x60` (5,658), `0x5f` (4,997), `0x89` (4,111),
  `0xf9` (2,875), `0x3` (2,562), `0x66` (2,030), `0x5` (1,643), …
- Overlap is small: **91 sids in store1 only, 71 in store2 only, 28 in both.**

Reading: store1 is the **factory/secure store** (identity + security material, shipped
empty/zeroed), store2 is the **runtime/config store** (per-unit settings accumulated in
service). This is a structural confirmation of the two-store model the client docs inferred.

### B.2 Checksum algorithm (corrected)

The stored checksum at header `+0x20` is an **additive byte-sum** over the store region
with **only the 4 bytes at `+0x20` zeroed**. Verified both stores:

- store1: region `[0, 0xEF000)`, zero `[0x20,0x24)` → recomputed `0x18cbaf0` == stored. ✔
- store2: region `[0xEF000, EOF)`, zero `[0xEF000+0x20, +4)` → recomputed `0x954111f` ==
  stored. ✔

(Note: zeroing a wider window, e.g. `0x20..0x40`, gives a mismatch — the exclusion is
exactly the 4 checksum bytes.)

### B.3 Manifest integrity

`zlib.crc32(CX89200_UC2.bin)` = `0x8a710997`, which is field 2 of the
`0111_backup_sum/backup.sum` manifest line for this file
(`0,8a710997,00243375,...,SYSIPSX-DSLR/GL/CX89200_UC2.bin,`) — the CRC binds the exact image bytes.

### B.4 Security-relevant factory slots are all-zero (safety-verified)

Byte-verified in store1, so safe to quote sizes/offsets publicly:

| id | name | encoding | size | content |
|----|------|----------|------|---------|
| `0x2f90027` | SecVault slot 1 | fixed, attr=2 flag=0xff | 16,512 B | **all-zero** |
| `0x2f90028` | SecVault slot 2 | fixed, attr=2 flag=0xff | 4,224 B | **all-zero** |
| `0x2f90029` | SecVault slot 0 | fixed, attr=2 flag=0xff | 4,224 B | **all-zero** |
| `0x2ec0046` | SecVault slot 3 | vdata, attr=2 | 60,000 B (max 60,000) | **all-zero** |
| `0x3000000` | SSH ECDSA host key | fixed, attr=2 flag=0xff | 600 B | **all-zero** |
| `0x2cf0014` | GPS "clock adjusted" flag | literal | — | `01` (flag set) |

(The GPS record's `size_ofst` is a literal offset, so it carries no size field; the flag is a
single byte. The slot‑number labels follow the client-side SecVault descriptor table — slot 0 is
`0x2f90029`, slot 1 `0x2f90027`, slot 2 `0x2f90028`.)

The factory image ships the security slots **empty** — the SSH host key and SecVault
material are provisioned at first boot / manufacturing, not shipped. This matches the
client-side lifecycle in `ssh-provisioning.md` (key generated, then written).

### B.5 A client-side id cross-check — the Wi-Fi AP list

`NsBkSet.elf` writes the network AP list via `Backup_write(id = 0x02d50002)` with the
rodata tag `BKID_NET_SERVICE_AP_INFO_LIST`, and reads it back with `Backup_read(0x02d50003)`.
Resolving those ids through the store1 tables:

- `0x02d50002` → sid `0x2d5`, item 2 → **fixed, 2,600 B** (the AP-info-list slot). ✔
- `0x02d50003` → sid `0x2d5`, item 3 → present. ✔

So the client `BKID_*` name and the on-media slot line up exactly — the first independent
cross-confirmation that the client id space and the daemon record table agree. (Sid `0x2d5`
has 117 slots; item 0 holds an "Invalid Name" string-table, consistent with a name/validation
companion slot.)

### B.6 A runtime-config observation — custom keys

Store2 sid `0x89` (4,111 slots) item 1 payload begins `00 00 00 00 4b 45 59 21 ...` — the
ASCII **`KEY!`** tag, i.e. a custom-key / My-Menu-style config record. This is concrete
evidence that store2 holds user/service **key-binding configuration**, not just telemetry.
**HYPOTHESIS** on the exact UI feature; the `KEY!` tag and the sid's size profile are the
byte-level facts.

---

## C. Record semantics summary

- **attr** byte: `0x02` on the fixed security records (SecVault/SSH), `0x40` on the GPS flag,
  `0x00` on plain config records.
- **flag** byte: `0xff` marks the security-relevant fixed records; `0x00`/other on config.
- **Erased** (`size_ofst == 0xffffffff`) is the universal "absent" marker, honoured by both
  `Data_SearchId` (returns 0) and `Data_PrintID`.
- The three payload encodings (vdata / fixed / literal) let the store mix growable blobs,
  fixed-size security material, and inline literals without a per-record type tag — the mode
  is encoded in the top byte of the offset.

---

## D. What remains open

- **The `BKID_*` name → sid table** is not in any image; the name↔id bindings come from
  client caller context (and the one `NsBkSet` cross-check in §B.5). A full name inventory
  would need the daemon's debug/symbol table or runtime tracing.
- **Store2's role split** (which runtime sids are per-unit settings vs. service logs) is
  inferred from sid size profiles and the `KEY!` observation, not named.
- The **sid `0x13e`** family (106 slots, all-erased item 0 in store1) does not cleanly map to
  the low16 `0x02/0x03` ids the AP-list writer used; left open rather than guessed.

---

## Scope / safety

Owner's own firmware, read-only static analysis; no flashing, no re-signed or flashable images
produced. **No key material appears in this document** — and the security-relevant factory
slots are byte-verified all-zero, so their sizes/offsets carry no secret. The factory image is
the *shipped-empty* backup store, not a live unit's populated store.

## How this was checked

1. Ghidra 12.2 via REA CLI, decompile by address: `backup.ko` `Data_init` `0x104da0`,
   `Data_GetFormatRevision` `0x104cc0`, `Data_SearchId` `0x104f60`, `Data_PrintID` `0x104fa0`,
   `Temporary_Data_SearchId` `0x105350`, `senser_cmd_backup_offset_access` `0x10af88`.
2. Byte verification against `CX89200_UC2.bin`: header parse, two-store sid/record table walk
   (119 nonzero sids store1 / 99 store2), per-record tri-mode resolution, additive-checksum
   recompute (both stores match), `zlib.crc32` vs the `backup.sum` manifest.
3. Cross-check of the `NsBkSet.elf` AP-list writer id (`0x02d50002`) against the store1
   record table (resolves to the 2,600 B fixed slot).
4. Factory safety audit: SecVault slots 0–3, SSH host key, slot 3 — all verified all-zero
   before any size/offset was quoted.

Working artifacts (record tables, sid sets, decompile caches) are kept in the analysis
workspace as `q4_backup4_records*.json` and `q4_bko_*` / `q4_bkel_*` decompile caches.