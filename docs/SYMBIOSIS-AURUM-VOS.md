# AURUM IV × VELTRIX OS — SYMBIOSIS Native EL0 Integration Report

- **Branch**: `symbiosis-vos-native` (isolated worktree `/Users/dangzihao/Veltrix-Symbiosis/Veltrix-Native`, branched from `phase7-global-mail` `14d626b`)
- **Maturity Classification**: **`native-cli`** (honestly distinguished from `native-live`; VOS native 4-tab GUI and `no_std` `vodozemac` Olm port remain open)
- **Production Clearance**: **`false`** (QEMU HVF Native ≠ bare-metal hardware; independent cryptographic audit not yet performed)
- **Protected Untouched Trees**: `MedCore`, `/Users/dangzihao/Veltrix-Genesis-Day/Veltrix-Native`, `Veltrix-Romantica`, `V-Federation`, `V-Mail Public` (zero regressions verified).

---

## 1. VOS Native Capabilities & AURUM IV Dependency Matrix

| VOS Native Capability | Present in Microkernel / Userspace | How AURUM IV Uses It | Open Gap / Blocker |
|---|---|---|---|
| ARM64 EL0 Isolation & ELF64 Loader | Yes (`v_init` + `SYS_SPAWN` + per-process TTBR0) | `/bin/svc_aurum` (`140 KB`), `/bin/u_aurum` (`8.8 KB`), `/bin/u_aurum_evil` (`9.3 KB`) | None for CLI/service |
| Synchronous IPC + Shared Memory (`SHM`) | Yes (`SYS_IPC_CALL`/`REPLY` + `SYS_SHM_*`) | `veltrix.aurum` ops `1..16` with `16 KB` SHM frames + `libveltrix` SDK helpers | None |
| Kernel-Verified Caller Identity & V-FS ACL | Yes (`SYS_SYSINFO` service-PID lookup + IPC sender PID) | `svc_vfs.rs` enforces exclusive `veltrix.aurum` ownership of `/data/aurum/*`; hides `/data/aurum` from non-owner `ls /data`; returns `E_PERM` to unauthorized EL0 processes | Hardware TEE/HSM not present |
| Cryptographic Entropy (`VirtIO-RNG`) | Yes (`SYS_GETRANDOM` / `vos_fed_rng`) | Ed25519 + X25519 keygen, nonces, `aurum://<32-hex>` domain ID, relationship ID | None |
| Cryptography (`no_std` EL0) | Yes (RFC 9180 HPKE `X25519+HKDF-SHA256+ChaCha20Poly1305` + Ed25519 + SHA-256/HMAC) | Signed HPKE envelopes (`AURUM1|<kind>|...`) for Chat & V-Mail Private; V-Vault Encrypt-then-MAC (`ns:aurum-iv`) | `vodozemac` Olm Double Ratchet requires `no_std` port (`BLOCKED_NO_STD_PENDING_PORT`, honestly surfaced in `aurum status` & `aurum diag`) |
| Network (`svc_net` VirtIO-Net UDP/TCP) | Yes (`SYS_NET_*`, dual-QEMU socket bridge) | Cross-QEMU encrypted Chat & V-Mail Private exchange (`10.9.0.1 <-> 10.9.0.2`), verified **0 plaintext bytes on L2 wire** | Public Internet TLS/DNS deployment requires separate authorization |
| Persistent Storage (`VirtIO-Blk` V-FS) | Yes (`data.img` + `vfs_sync`) | `/data/aurum/vault.bin` encrypted state restored across full cold QEMU reboot | None |
| Native App Manifest & Shell Integration | Yes (`/boot/apps/aurum.json` + `v_shell` `apps` & `aurum` commands) | Native app registry entry (`runtime: "native-cli"`) + real EL0 execution | Full VOS native 4-tab GUI (`native-gui-partial` -> `native-live`) awaits VOS native windowing/text/input toolkit |
| Native A/V & Print Layout | Not yet in VOS Native | Blocked for VOS Native; macOS/iOS carry extracted V-Lens H.264/DSP + `LIBER MEMORIAE` PDF/EPUB | VOS audio/camera/WebRTC & native typesetting drivers pending |

---

## 2. Live Two-QEMU ARM64 HVF Verification Evidence (30/30 PASS)

Reproducible command:
```bash
python3 scripts/test_symbiosis_aurum.py
```
Full captured log: `reports/symbiosis-aurum-e2e-log.txt` (18.7s total runtime, **30/30 checks PASS**):
- Independent boot of Node A (`10.9.0.1`) & Node B (`10.9.0.2`) with zero host Python business proxy.
- `/bin/svc_aurum` supervised by `v_init` (`pid=22`) + `/bin/u_aurum` native EL0 CLI clean execution & exit (`CLEAN_EXIT_OK`).
- Real `VirtIO-RNG` Ed25519+X25519 identities distinct from V-ID login; identical mutual Safety Numbers (`3302F2C06FA9C97B`) across both QEMU nodes; 2nd-peer bind rejected (`E_BUSY`).
- Real unauthorized EL0 adversarial process `/bin/u_aurum_evil` verified **5/5 kernel/V-FS/IPC `E_PERM` rejections** (V-FS open, V-FS create, owner hijack, inbox IPC, memory IPC).
- Cross-QEMU real RFC 9180 HPKE + Ed25519 Chat (`chat`) and V-Mail Private (`letter`) delivery over VirtIO-Net UDP, with **L2 wire-tap confirming 0 plaintext occurrences across 10 captured Ethernet frames (1,196 bytes)**.
- Non-owner `ls /data` hides `/data/aurum`; V-Mail Public completely isolated.
- MEMORIA persistence + 1-year `LIBER MEMORIAE` lock (`locked_1yr_gate`, personal export unrestricted).
- **Full cold reboot of Node B** restoring identity, binding, `aurum://` domain, Chat message, V-Mail Private letter, and Memory entry from encrypted VirtIO-Blk `data.img`.
- **Veltrix-Native Zero-Regression**: Host Rust unit tests (`11 + 9 passed`) + `./scripts/test_vmail.sh` (**5/5 boots × 56 markers + cross-reboot + tamper rejection + backup superblock recovery: `RESULT=PASS`**).
