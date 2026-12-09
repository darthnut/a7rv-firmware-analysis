# Backup record format & the on-media store

**Summary.** The daemon-side record format and the physical `Backup.bin` layout are now decoded.
A stored item is a **6-byte record** `[attr][0][size_ofst u32 LE][flag]` whose offset field is
**tri-mode** (top byte selects vdata / fixed / literal), and `size_ofst == 0xffffffff` means
absent/erased. The factory image is **two independent `BK4` stores** — a factory/secure store
holding every security sid and a runtime/config store — and both carry an additive checksum that
recomputes exactly. The security-relevant factory slots are byte-verified **all-zero**: key
material is provisioned at first boot, never shipped.

**Where.** `kmod/backup.ko` (Ghidra/REA, decompile by address): `Data_init` `0x104da0` (header
parse), `Data_SearchId` `0x104f60` (id → record slot), `Data_PrintID` `0x104fa0` (the record
encoding), `senser_cmd_backup_offset_access` `0x10af88` (kernel bulk-read transport). Verified
against the factory store image `0110_backup/.../CX89200_UC2.bin` (2,372,469 B, magic `BK4`).

**Mechanism.**
- **Id resolution (daemon-side confirmation):** `Data_SearchId` walks a two-level table — a
  6-byte **sid entry** `[u16 count][i32 rec_base]` per subsystem, then a 6-byte **record** per item
  slot — exactly realising the client-side `id = subsystem<<16 | item` scheme.
- **Record encoding (`Data_PrintID`):** `size_ofst` top byte selects the payload layout —
  `0x00` = vdata (`u16 size`, `u16 max`, data at +4); `0xff` = fixed (`u16 size`, data at +2);
  other = literal (raw bytes at the offset). All offsets are relative to the store base.
- **Two stores:** store1 @`0x0` (factory/secure; 119 nonzero sids incl. SecVault `0x2f9`/`0x2ec`,
  SSH `0x300`, GPS `0x2cf`; 27,799 present slots) and store2 @`0xEF000` (runtime/config; 99 nonzero
  sids, none of the security ones; 22,265 present slots). Only 28 sids appear in both.
- **Integrity:** each store's header `+0x20` holds an **additive byte-sum** over the store region
  with only those 4 bytes excluded — both stores recompute to the stored value. The whole image's
  `zlib.crc32` matches the `backup.sum` manifest field.
- **Client cross-check:** `NsBkSet.elf`'s AP-list writer id `0x02d50002` resolves to a **2,600 B
  fixed** slot in store1 under the tag `BKID_NET_SERVICE_AP_INFO_LIST` — the first independent
  client-name↔on-media-slot agreement.

**Verification.** *light (daemon decompile + byte-verified).* Every cited `backup.ko` function was
decompiled by address; the sid/record tables, both stores' checksums, the AP-list slot and the
all-zero factory security slots were byte-read from the factory image. Payload *labels* beyond the
cross-checked rows remain caller-context inference (see the registry page).

**Boundary / open.** The **`BKID_*` name → sid table is not in any image**; name↔id bindings still
come from client caller context. Store2's per-sid roles are inferred from size profiles plus a
`KEY!`-tagged custom-key record (HYPOTHESIS on the exact UI feature). Sid `0x13e` does not cleanly
map to the AP-list writer's low16 ids — left open. The live (populated) store of a serviced unit is
not in the extraction; this is the shipped-empty factory store.

**Source.** [framework-runs/backupreg-map.md](../../framework-runs/backupreg-map.md) (full daemon
decompiles + byte verification) · [persistence/backup-registry.md](backup-registry.md) (client id
registry) · [persistence/backup-store.md](backup-store.md) (store model / cipher).