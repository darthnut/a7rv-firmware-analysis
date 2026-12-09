# a7R V — MUI generation path & the QID `0x25906be` provider hunt (addendum pass)

Scope: independent verification pass over the owner's own extracted a7R V firmware
(Ver 4.00, BODYDATA.DAT → UFU → FDAT → `fdat_plain_full.bin`, model `0x11030080`,
body 700.107.034, chassis CXD90057+CXD90058), building on `keyservice-map.md` and
`keywrap-map.md`. **Mechanism, offsets and call shapes only — no key material, no
re-signed images.** Inference beyond decompiled code is tagged **HYPOTHESIS**.

Binaries used: `libInfraCrypt.so` (plain aarch64, Ghidra/REA), `libsecvlt.so`,
`libInfraCryptCore.so` (readelf/strings/entropy level — packed), `libObj.so`,
`libmpr.so`, `libAiDictionary.so`, `libBackupManager.so`, `kmod/dmm.ko`,
`kmod/backup.ko`, `kmod/osal_uipc.ko`, `cpapp-b.bin`. Tooling: Ghidra 12.2 via the
REA CLI (decompile by address), plus custom Capstone/struct sweeps for
wide-immediate materialisations across whole trees.

---

## A. Verification of the client protocol (confirms `keyservice-map.md` byte-for-byte)

`libsecvlt.so` fully decompiled this pass (all 8 exported functions plus internals;
pseudo-code saved as `secvlt_client_decompiled.c` in the working notes):

- `FUN_001010e8` — `osal_snd_sync_msg(0x25906be, msg)`; reply chunks copied from
  `(msg+5, len msg[4])`; error `-0x3fa`.
- `FUN_0010117c` — the chunked RPC primitive: `osal_valloc_msg_wait(0x25906be,&m,0x428,1)`;
  `m[0]=cmd, m[1..3]=args, m[4]=chunklen`; payload at `+5` in `0x400` chunks;
  flag bit 1 = copy-in, bit 0 = copy-out. Matches the recorded protocol exactly.
- `FUN_001012d0` — cmd 5 = release handle. `FUN_00101458` — load path: `Backup_nread`
  + magic `"SECVAULT"` + mask compare `(*(param_2+0x18) & (*(vault+0x50)^0xffffffff))`.
  `FUN_00101324` — save path: `Backup_write` + optional `Backup_sync_subsystem`.
  `FUN_00101380` — `clean_vlt_data` with asserts `"maxsize > 0","sec_vault_internal.c",0xcc`.

The repo's protocol description is therefore **confirmed** against a fresh
decompile of both clients.

## B. OQ #2 — the provider of QID `0x25906be` is absent from the entire image

The repo recorded the QID as a code-only immediate (zero raw-byte hits) with
`appFw.so` as the best on-disk candidate (HYPOTHESIS). This pass ran the decisive
searches across the **whole extracted tree (1,135 files, 694 ELFs)**:

1. **Raw constant sweep.** `0x025906be` as u32/u64, LE and BE, every file:
   **exactly one hit**, inside the compressed payload of
   `usr/share/app/image_00_23_IPSX.uxc` at file offset `0xeae5b`. That container is
   UI resource data (`uxd\x07` magic); the ±2 KB window has entropy 6.87 with no
   surrounding structure — a statistical coincidence (~0.2 % expected chance of any
   4-byte match in a 9.6 MB blob), **not a code reference**.
2. **Wide-immediate materialisations.** Twelve `movz`/`movk` sites across five
   files — `appFw.so` (`0x35a9114`, `0x35a92ac`), `libAiDictionary.so` (`0x8580`,
   `0x8718`), `libBackupManager.so` (`0x106c`, `0x1204`), `libmpr.so`
   (`0x1a62d0`, `0x1a6468`, `0x2b70c0`, `0x2b7258`), `libsecvlt.so` (`0x1104`,
   `0x124c`) — **all are client uses** (send/valloc on the queue), none is a
   registration.
3. **`libInfraCryptCore.so` refuted as the packed server.** Its `.text`/`.rodata`
   are encrypted (WIBU CME; see §E). Its import table carries only client
   messaging APIs (`osal_snd_msg`, `osal_snd_sync_msg`, `osal_valloc_msg_wait`,
   `osal_set_msg_src`, `osal_free_msg`) and **never**
   `osal_reg_sync_msg_queue_cb` / `osal_reg_msg_queue_cb`. A packed library cannot
   register a queue without importing the registration API; it is a client.
4. **CP firmware swept and closed.** `cpapp-b.bin` (17.6 MB, Thumb, base `0x108000`)
   fully swept at 2-byte alignment in 2.1 s: **72,757 `movw`/`movt` wide
   immediates catalogued**; zero with `imm == 0x6be` or `imm == 0x259` in any
   register; zero raw u32/u64 LE/BE. Also raw-scanned: `cpImg.dat`,
   `mini_ldr.bin`, `loader_spi.bin`, `DGU.bin`, `DmmCfg.bin` — all negative.
5. **`libObj.so` cleared.** 125 `osal_*reg*msg_queue*` call sites across three PLT
   stubs (`osal_unreg_msg_queue_cb` @0x57b40, `osal_reg_sync_msg_queue_cb` @0x583f0,
   `osal_reg_msg_queue_cb` @0x58860). Every call site's QID argument decoded by
   backward scan for the `movz w0` / `movk w0,#x,lsl #16` materialisation: the
   queues libObj registers are its own subsystem's (`0x80924126`, `0x807b018d`,
   `0x807a0027/29`, `0x80a00212–0x80a00421`, `0x910040`, `0x4b0231`, `0x4b0376`,
   `0x811b02a8/2a9/2aa`, …). **No raw u32 occurrence and no `movz #0x6be` +
   `movk #0x259,lsl #16` pair anywhere in the file.**
6. **`libInfraCrypt.so` itself cleared.** Its five `reg_sync` sites register
   `0x82ee920` (×4) and `0x82eca11` (the senser queue, from `iCryptSenser_init`
   @0x3b68: `mov w0,#0xa11; movk w0,#0x82ec,lsl #16; bl reg_sync`). Neither is
   `0x25906be`. Its `unreg` sites mirror the same two QIDs.
7. **Kernel side.** `kmod/backup.ko` registers `0x3e0811`; `libsencore.so`
   registers `0x3d025f`; `libmpr.so`'s dynamic registration
   (`0x2c9fd8`) registers its own subsystem `0x91xxxx` queues (`0x91000040` via
   `osal_dynamic_id`). `bk.elf` (present in this image, contra the repo's note that
   it was missing) imports no registration API and does not reference the QID.

**Result: no binary in the image registers or materialises `0x25906be` as a
server.** The repo's two hypotheses — appFw.so as provider, and a kernel
subscriber for slot `0x06be` — are both refuted with evidence. Remaining
hypothesis space:

- **(a) Runtime/factory provisioning** — the queue is registered by a source not
  in BODYDATA.DAT (provisioning token, secure-element helper, or first-boot
  injection). Consistent with a QID that is never persisted as data.
- **(c) A binary this firmware version doesn't ship** (`av-cam.bin`, `Backup.bin`
  are already known-missing from `/system`).
- **(d) A secure element / TEE** outside the AP filesystem entirely.

Method note (reusable): AArch64 wide-immediate pair scan = MOVZ32 base
`0x52800000`, MOVK32 hw=1 is `0x72A00000` under mask `0xFFE00000` (not
`0x72800000` — that only matches hw=0 and silently misses half the pairs);
BL target resolution must account for PLT stubs being entered at entry+4 on some
linker layouts. Thumb `movw`/`movt` detection: `hw1 & 0xFFF0 ∈ {0xF240..0xF2C0}`
and `(w>>16)&0xF800 == 0`, validated on 72,757 catalogued instructions.

## C. OQ #1 — the MUI pipeline ties device identity to the crypto spine

`libInfraCrypt.so` (plain aarch64) exposes an iCrypt "senser" server.
`iCryptSenser_init` @0x3b68 registers queue **`0x82eca11`** with callback
`FUN_00102f24` (= `ics_funcCbSenser`; decompiled, helpers `ics_senserMalloc/Free`,
`ics_convertMmap`, `ics_getModelName`, `ics_getSerialNumber`, `ics_generateMui`).

`ics_funcCbSenser` dispatch: magic `*(short*)(msg+0x24) == 0x610`, command word at
`+0x26`. Cmd 1 requires `iCrypt_HasPrivateKey(0x20300006)` **and**
`iCrypt_HasPublicKey(0x20300006)` plus two cleared globals, then
`osal_dynamic_id(0x2a, 0x2ec, ...)` and `osal_valloc_msg_wait(0x61003c, ..., 0x28, 1)`
— a DMA extent from `dmm.ko`.

**`ics_generateMui`** (the MUI = per-device manifest for Sony's service chain):

1. `Backup_nread(0x3e0005)` → model string (`strnlen(..., 0xf)`, error if > 15).
2. `Backup_nread(0xe70003)` → serial; the pseudocode explicitly errors unless the
   read length **equals 4** → exactly 4 serial bytes.
3. `calloc(0x248)` blob layout: `version ‖ model@+0x08 ‖ serial@+0x18 ‖
   DER pubkey@+0x20 = iCrypt_GetPublicKeyDer(0x20300006) ‖ hash(0x148 bytes) =
   iCrypt_HashData(0x40300006, ptr, 0x148) ‖ seal@+0x148 =
   iCrypt_EncryptData(0x20300006, hash)`.
4. Written at offset 4 of a shared buffer whose physical address comes from the
   `dmm.ko` extent, then `mmap("/dev/mem")` — i.e. the blob is handed off via a
   physically-addressed DMA buffer.

Significance for OQ #1: the camera's service/identity pipeline is
**device-identity (model + 4-byte serial) → hashed → sealed with the iCrypt
key handle `0x20300006`**. This is the same key handle family the Backup client
and `libmpr.so` use (`0x20300006`/`0x40300006` census: libInfraCrypt 12 hits +
libmpr; raw in `cpapp-b.bin` and `libgstaxcmux.so`). It is strong evidence that
the crypto spine binds to per-device identity material — but the MUI seal key is
*iCrypt-internal*; whether the SecVault/key-service KEK (QID `0x25906be`) uses
the same root remains **UNRESOLVED** (the KEK itself never leaves the provider,
which is out of image).

**HYPOTHESIS (tagged, unverified):** the `osal_dynamic_id(0x2a, 0x2ec, ...)`
subsystem `0x02ec` matches the subsystem of SecVault slot 3
(`0x6ea8c226 / 0x02ec / QID 0x02ec0046 / 60000 B`, the slot with no consumer in
any image). If confirmed at runtime, slot 3 may be the iCrypt/MUI side's own
vault — a concrete lead for OQ #3.

`dmm.ko` itself is a pure DMA extent allocator
(`dmm_ext_ctrl_AllocExtent/FreeExtent/GetExtentSize/RendezvousExtent`,
`dmm_uipc_SndMsgPri`, `/proc/udm/dmm_*`, zero crypto strings): transport, not a
key store.

## D. Second MUI consumer — `libmpr.so`

`libmpr.so` carries `SKD_Sign`/`SKD_Verify` plus `iCrypt_*` calls
(`mpr::sig_hash::SkdSignAtSigAndHashThread` @0x2c4e4c; iCrypt handles at
0x2bb628/0x2bbb30/0x2bb714/0x2c3ae8). Its dynamic registration (@0x2c9fd8)
registers `0x91xxxx` own-subsystem queues (`0x91000040` via `osal_dynamic_id`,
callback `0x2c99ec`; also seen `0x80c70047`) — **not** the key service. So
libmpr is a second independent consumer of the MUI/signing stack, not the
provider of `0x25906be`.

## E. WIBU CodeMeter boundary (where static analysis ends)

`libInfraCryptCore.so` `.text` (0x64000/0x1b47b4) and `.rodata` (0x2187d0) have
entropy ≈ 8.0. `.init` @0x63078 → unpacker @0x34022c: `mkstemp
/tmp/share.XXXXXX`, tag `"WBSHD"` @0x350400, embedded ELF @0x350438 =
`libaxenginecme.so` (WIBU CME runtime, 1,838,096 B; exports `_init`,
`iCryptCore_main`, `_fini`, `icc_verifyDataCore`). 16,444 `R_AARCH64_RELATIVE`
relocs → 2,912 distinct target functions; zero plaintext `bl` into crypto PLT.
**The iCrypt key handling (including the `0x20300006` handle internals and any
KEK derivation) is unreachable statically** without a runtime dump of the
unpacked text or the CME key. This is the honest boundary for OQ #1 from the
AP-filesystem side.

## F. SecVault vault table (partial OQ #3)

`libsecvlt.so` `.rodata` @0x1c20: `"SECV" "AULT"`; 32-byte entries @0x1c30:

| vault id | subsystem | QID | max size | index |
|---|---|---|---|---|
| `0x50369614` | `0x02f9` | `0x02f90029` | `0x1000` | `0x34` |
| `0x25f174ad` | `0x02f9` | `0x02f90027` | `0x4000` | `0x32` |
| `0x35c1a8a2` | `0x02f9` | `0x02f90028` | `0x1000` | `0x33` |
| `0x6ea8c226` | `0x02ec` | `0x02ec0046` | `0xea60` | `0x30` |

Subsystem `0x02ec` matches the iCrypt senser dynamic-id subsystem (HYPOTHESIS,
§C). The first three vault ids are **absent** from appFw/libmpr/libAiDictionary/
libBackupManager (negative xref; internal table `tbl_vault_id@0x4158 =
[0,0,0,0,0x35c1a8a2,0x50369614,0]`).

## G. Negative results worth recording

- SPACC/Verimatrix = content DRM, not the backup KEK: `libCryptoController.so`
  identifies as `DefInfraVericLiveStreaming`; `elpspacc*.ko` expose no
  registration API and no `0x25906be`.
- `osal_uipc.ko` / `libosal_uipc.so` = generic transport ("OSAL Version 4.2",
  `Etools-OSAL-UIPC_191H/driver/{kif.c,msgq.c,bsem.c}`, 473 exports, no crypto).
- Backup handle census: `0x3e0005` (model) and `0xe70003` (serial) are spread
  over ~10 libraries each — widely-used identity items, consistent with §C.

## Scope/safety

Owner's own firmware, read-only static analysis; no flashing, no re-signed or
flashable images produced; **no key material appears in this document**. FDAT
container keys (used only to unpack the analysis image) are container keys, not
the eMMC AES-XTS keys and not any device secret.

## How this was checked

1. Ghidra 12.2 via REA CLI, decompile by procedure name/address:
   `libInfraCrypt.so` `FUN_00102f24` and helpers; `libsecvlt.so` all exports
   (`FUN_001010e8`, `FUN_0010117c`, `FUN_001012d0`, `FUN_00101324`, `FUN_00101380`,
   `FUN_00101458`, …).
2. Tree-wide raw sweep (u32/u64 LE+BE, 1,135 files) for `0x025906be`.
3. Capstone/struct wide-immediate sweeps: AArch64 `movz`/`movk` pair scan over
   all ELFs; Thumb `movw`/`movt` catalogue over `cpapp-b.bin` (72,757 entries).
4. PLT/GOT mapping per binary (`readelf -r` JUMP_SLOT → `.plt` stub walk →
   BL caller scan with entry+4 correction), then per-caller QID decode.
5. `libInfraCryptCore.so`: entropy, `.init` trace, embedded-ELF extraction,
   relocation census — no execution.