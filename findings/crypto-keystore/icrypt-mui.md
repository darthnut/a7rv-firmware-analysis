# iCrypt / MUI identity pipeline

**Summary.** The camera builds a per-device MUI manifest — model string + 4-byte serial + iCrypt
public-key hash, sealed with the device's iCrypt key handle — and hands it over a `dmm.ko` DMA
extent via `mmap("/dev/mem")`; the same key-handle family (`0x20300006`/`0x40300006`) is used by the
Backup client and `libmpr.so`, tying the crypto spine to per-device identity material.

**Where.** `libInfraCrypt.so` (plain aarch64): `iCryptSenser_init` `0x3b68` (registers senser queue
`0x82eca11`), dispatcher `FUN_00102f24` (= `ics_funcCbSenser`), `ics_generateMui`, helpers
`ics_getModelName`, `ics_getSerialNumber`, `ics_convertMmap`. Queue `0x61003c` = `kmod/dmm.ko`
(DMA extents). Backup items `0x3e0005` (model), `0xe70003` (serial, exactly 4 bytes).

**Mechanism.**
- **Dispatch.** Incoming senser message: magic `*(short*)(msg+0x24) == 0x610`, command word at
  `+0x26`. Cmd 1 requires `iCrypt_HasPrivateKey(0x20300006)` **and** `iCrypt_HasPublicKey(0x20300006)`
  plus two cleared globals, then `osal_dynamic_id(0x2a, 0x2ec, ...)` and
  `osal_valloc_msg_wait(0x61003c, ..., 0x28, 1)`.
- **MUI blob (`ics_generateMui`).** `calloc(0x248)`: `version ‖ model@+0x08 ‖ serial@+0x18 ‖
  DER pubkey@+0x20 = iCrypt_GetPublicKeyDer(0x20300006) ‖ hash(0x148 B) =
  iCrypt_HashData(0x40300006, ptr, 0x148) ‖ seal@+0x148 = iCrypt_EncryptData(0x20300006, hash)`.
  Model comes from `Backup_nread(0x3e0005)` (`strnlen(...,0xf)`, error if > 15); serial from
  `Backup_nread(0xe70003)` — the decompile errors unless the read length **equals 4**.
- **Hand-off.** Blob copied at offset 4 of a shared buffer; the physical address comes from the
  `dmm.ko` extent and is `mmap`'d through `/dev/mem`. `dmm.ko` is a pure extent allocator
  (`dmm_ext_ctrl_AllocExtent/FreeExtent/GetExtentSize/RendezvousExtent`, `/proc/udm/dmm_*`, zero
  crypto strings): transport, not a key store.
- **Second consumer.** `libmpr.so` carries `SKD_Sign`/`SKD_Verify` + `iCrypt_*`
  (`mpr::sig_hash::SkdSignAtSigAndHashThread` `0x2c4e4c`; handles at 0x2bb628/0x2bbb30/0x2bb714/
  0x2c3ae8). Its dynamic registration (`0x2c9fd8`) registers own-subsystem `0x91xxxx` queues
  (`0x91000040` via `osal_dynamic_id`, cb `0x2c99ec`) — not the key service.

**Verification.** *light (decompiled).* Dispatcher, MUI builder and hand-off decompiled by address
in `libInfraCrypt.so`; the 4-byte serial constraint and the `0x20300006`/`0x40300006` handle usage
are read directly from pseudocode; handle census cross-checked tree-wide. The iCrypt *internal*
key handling behind handle `0x20300006` is **out of reach**: `libInfraCryptCore.so` is WIBU-CME
packed (`.text`/`.rodata` entropy ≈ 8.0; `.init` unpacker writes an embedded `libaxenginecme.so`
runtime, tag `WBSHD`; 16,444 RELATIVE relocs → 2,912 functions; zero plaintext crypto PLT calls).
**HYPOTHESIS (tagged):** the `osal_dynamic_id(0x2a, 0x2ec, ...)` subsystem `0x02ec` matches the
subsystem of SecVault slot 3 (`0x6ea8c226`, 60000 B, no consumer in any image) — see
[secvault-slots](secvault-slots.md); unverified at runtime.

**Boundary / open.** Whether the SecVault/key-service KEK (QID `0x25906be`) shares this per-device
root is **UNRESOLVED** — the MUI seal key is iCrypt-internal and the provider is out of image
(see [key-wrapping-root](key-wrapping-root.md)). A runtime dump of the unpacked
`libInfraCryptCore.so` text (or the CME key) would be needed to go further; that is a
device-side step, out of scope for static analysis.

**Source.** [framework-runs/mui-map.md](../../framework-runs/mui-map.md) §C–§E