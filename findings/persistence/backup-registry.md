# Backup id registry — `(subsystem, item)` → payload

**Summary.** The id *scheme* is solid (`id = subsystem<<16 | item`, proven three ways), and the *registry*
— which id holds what — is now largely resolved: the SSH host key, the four SecVault ids, the GPS clock
flag and the Wi-Fi AP list are CONFIRMED against the daemon and the on-media store; the rest are read from
caller context with name-derived labels. The daemon-side **record format** and the two-store on-media layout
are now decoded (see *Where* below and the source doc).

**Where.** `libBackupManager.so` (`ghidra_extra`) for the scheme; callers in `libObj.so`,
`libInfraSSHManager.so`, `libsecvlt.so` across the loaded projects. `writeBackup` `0x10135c`,
`readBackupDecryption` `0x101594`, `BkDmn_write` `0x10128c` (the split); the SecVault descriptor table at
`libsecvlt.so` `0x101c30`. **Daemon side (new):** `kmod/backup.ko` — `Data_init` `0x104da0`,
`Data_SearchId` `0x104f60`, `Data_PrintID` `0x104fa0` (the record encoding); verified against the factory
store image `CX89200_UC2.bin`.

**Mechanism.**
- **Scheme:** `id[31:16] = subsystem (u16)`, `id[15:0] = item` — confirmed by `writeBackup` (subsystem
  used only for the size lookup), `readBackupDecryption` (id alone), and `BkDmn_write` (splits the id into
  separate wire fields). SecVault's descriptors independently build ids the same way — two producers, one
  layout.
- **CONFIRMED rows:** SSH ECDSA host key `0x300/0x3000000` (restored to `/tmp_network/ssh/ssh_host_ecdsa_key`
  mode 0600; full lifecycle in [ssh-provisioning](../service-mode/ssh-provisioning.md)); SecVault slots
  0–2 at subsystem `0x02f9` (`0x2f90029/27/28`) and slot 3 at `0x02ec0046`; a 1-byte GPS "clock adjusted
  by user" flag `0x2cf0014`.
- **HYPOTHESIS rows (ids CONFIRMED by disasm immediate, payload name-derived):** GPS-infra `0xa1` family
  (whole subsystem flushed together), InfraInput `0x7a`, touch calibration `0x7b`, `0x102`, `0x0f9`, a
  **physical-memory carve-out `0xfa`** (base+size fed to `open("/dev/mem")` + `mmap` + `memset 0x5a`), and
  `0x91`. The `BKID_*` string enums (Wi-Fi AP list, BT MAC, USB serial, country-code power table,
  thousands of `BKID_APP_*` settings) are name-derived only.
- **Daemon-resolved (new):** the Wi-Fi AP list `0x02d50002` (sid `0x2d5` item 2) is a **2,600 B fixed**
  slot in the factory store, written by `NsBkSet.elf` under the tag `BKID_NET_SERVICE_AP_INFO_LIST` — the
  first client-name↔on-media-slot cross-confirmation. The security-relevant factory slots (SecVault 0–3,
  SSH host key) are byte-verified **all-zero** in the shipped image (provisioned at first boot, not shipped).
  The on-media store is **two independent `BK4` stores**: a factory/secure store (all security sids) and a
  runtime/config store (dominated by config sids; carries a `KEY!`-tagged custom-key record).

**Verification.** *light (scheme + record format proven; most payload labels still inferred).* The id scheme
is proven three ways and now confirmed against the daemon's own `Data_SearchId`; the record encoding is
read from `Data_PrintID` and byte-verified against the factory store (both stores' additive checksums match);
payload *identity* is CONFIRMED only where the caller's own strings/symbols say so or the on-media slot
cross-checks, else **HYPOTHESIS**.

**Boundary / open.** The daemon-side record format and two-store layout are now resolved, but the
**`BKID_*` name → sid table is not in any image** — name↔id bindings still come from client caller context
(plus the one `NsBkSet` cross-check). The registry is a lower bound: generic table-driven helpers read ids
from a runtime table, and `Backup_read` has **167 xrefs** in `libObj.so` alone (the read side is sampled,
the write side enumerated). The store carries identity-bearing and security-relevant material (SSH key,
Wi-Fi, BT MAC, serial), not just photographic preferences. See [OPEN-QUESTIONS.md](../../OPEN-QUESTIONS.md)
item 4.

**Source.** [framework-runs/backupmap-map.md](../../framework-runs/backupmap-map.md) (client id registry) ·
[framework-runs/backupreg-map.md](../../framework-runs/backupreg-map.md) (daemon record format + on-media store)
