#!/usr/bin/env python3
"""Pack Veltrix Native Foundation 0.0.5 VFS0 read-only boot disk image.

Layout (512-byte sectors):
  Sector 0: Superblock
    [0..8]   magic = b"VFS0VELT"
    [8..12]  version = 1 (u32 LE)
    [12..16] entry_count (u32 LE)
    [16..20] total_sectors (u32 LE)
    [20..24] header_crc32 = IEEE CRC32(bytes[0..20])
  Sectors 1..1+ceil(entry_count/8): Directory table (64-byte entries)
    [0..40]  NUL-terminated absolute path (e.g. "/bin/u_ext_hello")
    [40..44] flags (u32 LE: 1=FILE, 2=DIR, 4=EXEC)
    [44..48] start_sector (u32 LE)
    [48..52] size_bytes (u32 LE)
    [52..56] data_crc32 (u32 LE)
    [56..64] reserved
  Remaining sectors: sector-aligned file payloads.
"""

import os
import struct
import sys
import zlib
from pathlib import Path

SECTOR = 512
MAGIC = b"VFS0VELT"
FLAG_FILE = 1 << 0
FLAG_EXEC = 1 << 2
DISK_SECTORS = 12288  # 6 MiB dedicated virtual boot disk


def make_bad_elf(entry: int, vaddr: int, flags: int, machine: int = 183, bad_magic: bool = False) -> bytes:
    buf = bytearray(256)
    buf[0:4] = b"\x00BAD" if bad_magic else b"\x7fELF"
    buf[4] = 2  # ELFCLASS64
    buf[5] = 1  # ELFDATA2LSB
    buf[6] = 1
    struct.pack_into("<H", buf, 16, 2)  # ET_EXEC
    struct.pack_into("<H", buf, 18, machine)
    struct.pack_into("<I", buf, 20, 1)
    struct.pack_into("<Q", buf, 24, entry)
    struct.pack_into("<Q", buf, 32, 64)  # e_phoff
    struct.pack_into("<H", buf, 52, 64)
    struct.pack_into("<H", buf, 54, 56)
    struct.pack_into("<H", buf, 56, 1)
    struct.pack_into("<IIQQQQQQ", buf, 64, 1, flags, 128, vaddr, vaddr, 16, 16, 4096)
    return bytes(buf)


def build_bootfs(root: Path, out_img: Path) -> None:
    bin_dir = root / "userspace" / "target" / "aarch64-unknown-none" / "release"
    entries: list[tuple[str, int, bytes]] = []

    # Static boot metadata & docs
    entries.append((
        "/boot/motd.txt",
        FLAG_FILE,
        b"Veltrix OS 0.1.0 (Awakening Alpha) - Self-developed Rust ARM64 Microkernel\n"
        b"Boot volume: VFS0 (RO) | Data volume: VFSW (/data) | Net: VirtIO-Net TCP/IP\n",
    ))
    entries.append((
        "/boot/version.txt",
        FLAG_FILE,
        b"version=0.1.0\ncodename=Awakening\narch=aarch64\nkernel=veltrix-native\n",
    ))
    entries.append((
        "/boot/config.txt",
        FLAG_FILE,
        b"init=/bin/v_init\nshell=/bin/v_shell\nservices=svc_kv,svc_echo,svc_log,svc_net,svc_vmail,svc_federation,svc_aurum\nmax_restarts=3\n",
    ))
    entries.append((
        "/boot/apps/aurum.json",
        FLAG_FILE,
        b'{"id":"aurum-iv","name":"AURUM IV","version":"0.8.0-symbiosis","arch":"aarch64","runtime":"native-cli","service":"veltrix.aurum","exec":"/bin/u_aurum","data_dir":"/data/aurum","caps":["svc.lookup","vfs.private.aurum","net.udp"],"production_clearance":false}\n',
    ))

    # Adversarial malformed ELFs for F03 V-Loader rejection tests
    entries.append(("/boot/bad_magic.elf", FLAG_FILE, make_bad_elf(0x400000, 0x400000, 5, bad_magic=True)))
    entries.append(("/boot/bad_wx.elf", FLAG_FILE, make_bad_elf(0x400000, 0x400000, 7)))  # PF_R|PF_W|PF_X
    entries.append(("/boot/bad_arch.elf", FLAG_FILE, make_bad_elf(0x400000, 0x400000, 5, machine=62)))  # x86_64
    entries.append(("/boot/bad_kaddr.elf", FLAG_FILE, make_bad_elf(0x40000000, 0x40000000, 5)))

    # External ELF64 binaries loaded directly from disk (NOT embedded in kernel!)
    ext_bins = [
        "u_ext_hello",
        "u_ext_calc",
        "u_ext_crash",
        "v_init",
        "v_shell",
        "svc_kv",
        "svc_echo",
        "svc_net",
        "svc_log",
        "u_shm_server",
        "u_shm_client",
        "u_sec_peer",
        "u_sec_hardening",
        "u_vfs_test",
        "svc_vmail",
        "u_vmail_test",
        "u_vmail_fuzz",
        "u_net_nf",
        "u_net_hold",
        "u_net_evil",
        "u_net_blk",
        "u_net_peer",
        "u_net_conc",
        "u_log_inject",
        "u_vmail_net",
        "u_vmail_rx",
        "u_vmail_poke",
        "u_vmail_tl",
        "u_tls_srv",
        "u_tls_test",
        "svc_vmail_net",
        "svc_vlens_entity",
        "u_vlens_entity_probe",
        "svc_federation",
        "u_fed_agent",
        "svc_aurum",
        "u_aurum",
        "u_aurum_evil",
    ]
    for name in ext_bins:
        p = bin_dir / name
        if not p.is_file():
            raise FileNotFoundError(f"Missing external ELF64 binary: {p}")
        data = p.read_bytes()
        entries.append((f"/bin/{name}", FLAG_FILE | FLAG_EXEC, data))

    # Optional native SDK-built sample apps (if built under target/sdk-apps/*.elf)
    sdk_dir = root / "target" / "sdk-apps"
    if sdk_dir.is_dir():
        for elf_p in sorted(sdk_dir.glob("*.elf")):
            entries.append((f"/bin/{elf_p.stem}", FLAG_FILE | FLAG_EXEC, elf_p.read_bytes()))

    dir_sectors = (len(entries) + 7) // 8
    cur_sector = 1 + dir_sectors
    image = bytearray(DISK_SECTORS * SECTOR)

    dir_records = []
    for path, flags, payload in entries:
        pb = path.encode("ascii")
        if len(pb) >= 40:
            raise ValueError(f"Path too long: {path}")
        sec_needed = (len(payload) + SECTOR - 1) // SECTOR
        if cur_sector + sec_needed > DISK_SECTORS:
            raise RuntimeError("bootfs.img capacity exceeded")
        off = cur_sector * SECTOR
        image[off : off + len(payload)] = payload
        crc = zlib.crc32(payload) & 0xFFFFFFFF
        dir_records.append((pb, flags, cur_sector, len(payload), crc))
        cur_sector += sec_needed

    # Write superblock (sector 0)
    sb = bytearray(SECTOR)
    sb[0:8] = MAGIC
    struct.pack_into("<III", sb, 8, 1, len(entries), DISK_SECTORS)
    sb_crc = zlib.crc32(sb[0:20]) & 0xFFFFFFFF
    struct.pack_into("<I", sb, 20, sb_crc)
    image[0:SECTOR] = sb

    # Write directory table (sectors 1..1+dir_sectors)
    for idx, (pb, flags, start_sec, size, crc) in enumerate(dir_records):
        sec_i = 1 + (idx // 8)
        ent_off = sec_i * SECTOR + (idx % 8) * 64
        image[ent_off : ent_off + len(pb)] = pb
        struct.pack_into("<IIII", image, ent_off + 40, flags, start_sec, size, crc)

    out_img.parent.mkdir(parents=True, exist_ok=True)
    out_img.write_bytes(image)
    print(f"[mkbootfs] wrote {out_img} ({len(entries)} entries, {cur_sector}/{DISK_SECTORS} sectors used)")


def main() -> None:
    root = Path(__file__).resolve().parent.parent
    out_img = Path(sys.argv[1]) if len(sys.argv) > 1 else root / "target" / "disks" / "bootfs.img"
    build_bootfs(root, out_img)


if __name__ == "__main__":
    main()
