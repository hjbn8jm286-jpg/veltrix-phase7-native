#![no_std]
#![no_main]

//! Foundation F02 & F07 — Isolated Userspace V-FS System Service (`"veltrix.vfs"`).
//! - Mounts read-only boot volume (`VFS0` on VirtIO blk0) at `/boot` and `/bin`.
//! - Mounts writable persistent data volume (`VFSW` on VirtIO blk1) at `/data`.
//! - Transfers bulk file data via V-SHM zero-copy shared memory mappings.
//! - Enforces read-only bounds, CRC32 integrity verification, disk-full (`E_NOSPC`),
//!   and backup-superblock crash recovery on `/data`.

use libveltrix::*;

const SECTOR: usize = 512;
const VFS0_MAGIC: [u8; 8] = *b"VFS0VELT";
const VFSW_MAGIC: [u8; 8] = *b"VFSWVELT";

const MAX_BOOT_ENTRIES: usize = 64;
const MAX_DATA_INODES: usize = 64;
const DATA_INODE_SECTORS: usize = 8; // 64 * 64B = 4096B = 8 sectors (sectors 2..10)
const DATA_BITMAP_START: u64 = 10;
const DATA_BITMAP_SECTORS: usize = 2; // 1024 bytes = 8192 sectors addressable
const DATA_BLOCKS_START: u32 = 16;
const MAX_OPEN_FDS: usize = 32;
const MAX_FILE_BYTES: usize = 640 * 1024; // 640 KiB

#[derive(Clone, Copy)]
struct BootEntry {
    name: [u8; 40],
    name_len: usize,
    flags: u32,
    start_sector: u32,
    size_bytes: u32,
    data_crc32: u32,
}

impl BootEntry {
    const fn empty() -> Self {
        Self {
            name: [0; 40],
            name_len: 0,
            flags: 0,
            start_sector: 0,
            size_bytes: 0,
            data_crc32: 0,
        }
    }
    fn name_bytes(&self) -> &[u8] {
        &self.name[..self.name_len]
    }
}

#[derive(Clone, Copy)]
struct DataInode {
    used: bool,
    flags: u32,
    name: [u8; 36], // Relative to `/data/`, e.g. `hello.txt` or `dir/file.txt`
    name_len: usize,
    size_bytes: u32,
    start_sector: u32,
    alloc_sectors: u32,
    data_crc32: u32,
}

impl DataInode {
    const fn empty() -> Self {
        Self {
            used: false,
            flags: 0,
            name: [0; 36],
            name_len: 0,
            size_bytes: 0,
            start_sector: 0,
            alloc_sectors: 0,
            data_crc32: 0,
        }
    }
    fn name_bytes(&self) -> &[u8] {
        &self.name[..self.name_len]
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum VolKind {
    None,
    Boot,
    Data,
}

#[derive(Clone, Copy)]
struct OpenFile {
    used: bool,
    owner_pid: u32,
    vol: VolKind,
    index: usize,
    cursor: u32,
}

impl OpenFile {
    const fn empty() -> Self {
        Self {
            used: false,
            owner_pid: 0,
            vol: VolKind::None,
            index: 0,
            cursor: 0,
        }
    }
}

struct VfsState {
    blk_boot: Option<u32>,
    blk_boot_sectors: u64,
    boot_ok: bool,
    boot_entries: [BootEntry; MAX_BOOT_ENTRIES],
    boot_count: usize,

    blk_data: Option<u32>,
    blk_data_sectors: u64,
    data_ok: bool,
    data_corrupt: bool,
    data_gen: u64,
    data_inodes: [DataInode; MAX_DATA_INODES],
    data_bitmap: [u8; DATA_BITMAP_SECTORS * SECTOR],

    fds: [OpenFile; MAX_OPEN_FDS],
}

static mut VFS: VfsState = VfsState {
    blk_boot: None,
    blk_boot_sectors: 0,
    boot_ok: false,
    boot_entries: [BootEntry::empty(); MAX_BOOT_ENTRIES],
    boot_count: 0,

    blk_data: None,
    blk_data_sectors: 0,
    data_ok: false,
    data_corrupt: false,
    data_gen: 0,
    data_inodes: [DataInode::empty(); MAX_DATA_INODES],
    data_bitmap: [0; DATA_BITMAP_SECTORS * SECTOR],

    fds: [OpenFile::empty(); MAX_OPEN_FDS],
};

fn rd_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}
fn rd_u64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        b[off],
        b[off + 1],
        b[off + 2],
        b[off + 3],
        b[off + 4],
        b[off + 5],
        b[off + 6],
        b[off + 7],
    ])
}
fn wr_u32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}
fn wr_u64(b: &mut [u8], off: usize, v: u64) {
    b[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

fn c_len(b: &[u8]) -> usize {
    b.iter().position(|&c| c == 0).unwrap_or(b.len())
}

impl VfsState {
    fn probe_block_caps(&mut self) {
        for h in 1..32u32 {
            let mut info = BlkInfo::empty();
            if blk_info(h, &mut info) == E_OK {
                if info.read_only != 0 && self.blk_boot.is_none() {
                    self.blk_boot = Some(h);
                    self.blk_boot_sectors = info.capacity_sectors;
                } else if info.read_only == 0 && self.blk_data.is_none() {
                    self.blk_data = Some(h);
                    self.blk_data_sectors = info.capacity_sectors;
                } else if self.blk_boot.is_none() {
                    self.blk_boot = Some(h);
                    self.blk_boot_sectors = info.capacity_sectors;
                }
            }
        }
    }

    fn mount_boot(&mut self) {
        let Some(cap) = self.blk_boot else {
            return;
        };
        let mut sec = [0u8; SECTOR];
        if blk_read(cap, 0, 1, &mut sec) < 0 {
            return;
        }
        if sec[0..8] != VFS0_MAGIC {
            print("[svc:vfs] WARN: boot volume bad magic\n");
            return;
        }
        let ver = rd_u32(&sec, 8);
        let count = rd_u32(&sec, 12) as usize;
        let stored_crc = rd_u32(&sec, 20);
        let calc_crc = crc32(&sec[0..20]);
        if ver != 1 || count > MAX_BOOT_ENTRIES || stored_crc != calc_crc {
            print("[svc:vfs] WARN: boot volume superblock checksum mismatch\n");
            return;
        }

        // Read directory table sectors (8 entries per 512-byte sector starting at sector 1)
        let dir_sectors = (count + 7) / 8;
        let mut loaded = 0usize;
        for s in 0..dir_sectors {
            if blk_read(cap, 1 + s as u64, 1, &mut sec) < 0 {
                return;
            }
            for k in 0..8 {
                if loaded >= count {
                    break;
                }
                let off = k * 64;
                let mut e = BootEntry::empty();
                e.name.copy_from_slice(&sec[off..off + 40]);
                e.name_len = c_len(&e.name);
                e.flags = rd_u32(&sec, off + 40);
                e.start_sector = rd_u32(&sec, off + 44);
                e.size_bytes = rd_u32(&sec, off + 48);
                e.data_crc32 = rd_u32(&sec, off + 52);
                self.boot_entries[loaded] = e;
                loaded += 1;
            }
        }
        self.boot_count = loaded;
        self.boot_ok = true;
        print("[svc:vfs] mounted VFS0 bootfs entries=");
        print_u64(loaded as u64);
        print("\n");
    }

    fn parse_vfsw_super(sec: &[u8; SECTOR]) -> Option<(u64, u64)> {
        if sec[0..8] != VFSW_MAGIC {
            return None;
        }
        let ver = rd_u32(sec, 8);
        let max_inodes = rd_u32(sec, 12) as usize;
        let total_sectors = rd_u64(sec, 16);
        let gen = rd_u64(sec, 24);
        let stored_crc = rd_u32(sec, 32);
        let calc_crc = crc32(&sec[0..32]);
        if ver != 1 || max_inodes != MAX_DATA_INODES || stored_crc != calc_crc {
            return None;
        }
        Some((total_sectors, gen))
    }

    fn build_vfsw_super(&self, sec: &mut [u8; SECTOR]) {
        *sec = [0u8; SECTOR];
        sec[0..8].copy_from_slice(&VFSW_MAGIC);
        wr_u32(sec, 8, 1);
        wr_u32(sec, 12, MAX_DATA_INODES as u32);
        wr_u64(sec, 16, self.blk_data_sectors);
        wr_u64(sec, 24, self.data_gen);
        let c = crc32(&sec[0..32]);
        wr_u32(sec, 32, c);
    }

    fn is_all_zero(buf: &[u8]) -> bool {
        buf.iter().all(|&b| b == 0)
    }

    fn mount_data(&mut self) {
        let Some(cap) = self.blk_data else {
            return;
        };
        let mut s0 = [0u8; SECTOR];
        let mut s1 = [0u8; SECTOR];
        if blk_read(cap, 0, 1, &mut s0) < 0 || blk_read(cap, 1, 1, &mut s1) < 0 {
            self.data_corrupt = true;
            return;
        }

        if Self::is_all_zero(&s0) && Self::is_all_zero(&s1) {
            // Fresh blank volume -> format cleanly
            if self.format_data_volume().is_ok() {
                self.data_ok = true;
                print("[svc:vfs] formatted fresh VFSW data volume sectors=");
                print_u64(self.blk_data_sectors);
                print("\n");
            } else {
                self.data_corrupt = true;
            }
            return;
        }

        // Try primary superblock; fall back to backup superblock on single-sector corruption
        let parsed = match Self::parse_vfsw_super(&s0) {
            Some(p) => Some(p),
            None => {
                if let Some(bp) = Self::parse_vfsw_super(&s1) {
                    print("[svc:vfs] WARN: primary VFSW superblock corrupt, recovered from backup\n");
                    let _ = blk_write(cap, 0, 1, &s1);
                    Some(bp)
                } else {
                    None
                }
            }
        };

        let Some((_total, gen)) = parsed else {
            self.data_corrupt = true;
            print("[svc:vfs] ERROR: VFSW data volume corrupted (both superblocks invalid)\n");
            return;
        };
        self.data_gen = gen;

        // Load inode table (sectors 2..10)
        let mut sec = [0u8; SECTOR];
        for s in 0..DATA_INODE_SECTORS {
            if blk_read(cap, 2 + s as u64, 1, &mut sec) < 0 {
                self.data_corrupt = true;
                return;
            }
            for k in 0..8 {
                let idx = s * 8 + k;
                let off = k * 64;
                let used = sec[off] != 0;
                let mut inode = DataInode::empty();
                inode.used = used;
                if used {
                    inode.flags = rd_u32(&sec, off + 4);
                    inode.name.copy_from_slice(&sec[off + 8..off + 44]);
                    inode.name_len = c_len(&inode.name);
                    inode.size_bytes = rd_u32(&sec, off + 44);
                    inode.start_sector = rd_u32(&sec, off + 48);
                    inode.alloc_sectors = rd_u32(&sec, off + 52);
                    inode.data_crc32 = rd_u32(&sec, off + 56);
                }
                self.data_inodes[idx] = inode;
            }
        }

        // Load allocation bitmap (sectors 10..12)
        if blk_read(
            cap,
            DATA_BITMAP_START,
            DATA_BITMAP_SECTORS,
            &mut self.data_bitmap,
        ) < 0
        {
            self.data_corrupt = true;
            return;
        }

        self.data_ok = true;
        let mut used_cnt = 0u64;
        for i in 0..MAX_DATA_INODES {
            if self.data_inodes[i].used {
                used_cnt += 1;
            }
        }
        print("[svc:vfs] mounted VFSW data volume gen=");
        print_u64(self.data_gen);
        print(" entries=");
        print_u64(used_cnt);
        print("\n");
    }

    fn format_data_volume(&mut self) -> Result<(), i64> {
        let Some(_cap) = self.blk_data else {
            return Err(E_NOTFOUND);
        };
        if self.blk_data_sectors < 32 {
            return Err(E_NOSPC);
        }
        self.data_gen = 1;
        for i in 0..MAX_DATA_INODES {
            self.data_inodes[i] = DataInode::empty();
        }
        self.data_bitmap = [0u8; DATA_BITMAP_SECTORS * SECTOR];
        // Mark metadata sectors 0..DATA_BLOCKS_START as allocated
        for s in 0..DATA_BLOCKS_START as usize {
            self.bm_set(s, true);
        }
        self.flush_data_metadata()
    }

    fn bm_get(&self, sec: usize) -> bool {
        let byte = sec / 8;
        let bit = sec % 8;
        if byte >= self.data_bitmap.len() {
            return true;
        }
        (self.data_bitmap[byte] & (1u8 << bit)) != 0
    }

    fn bm_set(&mut self, sec: usize, used: bool) {
        let byte = sec / 8;
        let bit = sec % 8;
        if byte >= self.data_bitmap.len() {
            return;
        }
        if used {
            self.data_bitmap[byte] |= 1u8 << bit;
        } else {
            self.data_bitmap[byte] &= !(1u8 << bit);
        }
    }

    fn alloc_data_sectors(&mut self, count: u32) -> Option<u32> {
        if count == 0 {
            return Some(0);
        }
        let limit = (self.blk_data_sectors as usize).min(self.data_bitmap.len() * 8);
        let need = count as usize;
        let mut run = 0usize;
        let mut start = DATA_BLOCKS_START as usize;
        for s in (DATA_BLOCKS_START as usize)..limit {
            if !self.bm_get(s) {
                if run == 0 {
                    start = s;
                }
                run += 1;
                if run == need {
                    for k in start..start + need {
                        self.bm_set(k, true);
                    }
                    return Some(start as u32);
                }
            } else {
                run = 0;
            }
        }
        None
    }

    fn free_data_sectors(&mut self, start: u32, count: u32) {
        if start < DATA_BLOCKS_START || count == 0 {
            return;
        }
        for s in start..(start + count) {
            self.bm_set(s as usize, false);
        }
    }

    /// Crash-consistent metadata commit:
    /// 1) Write bitmap, 2) Write inode table, 3) Increment generation & write primary superblock,
    /// 4) Write backup superblock.
    fn flush_data_metadata(&mut self) -> Result<(), i64> {
        let Some(cap) = self.blk_data else {
            return Err(E_NOTFOUND);
        };
        if blk_write(
            cap,
            DATA_BITMAP_START,
            DATA_BITMAP_SECTORS,
            &self.data_bitmap,
        ) < 0
        {
            return Err(E_IO);
        }
        for s in 0..DATA_INODE_SECTORS {
            let mut sec = [0u8; SECTOR];
            for k in 0..8 {
                let idx = s * 8 + k;
                let off = k * 64;
                let inode = &self.data_inodes[idx];
                if inode.used {
                    sec[off] = 1;
                    wr_u32(&mut sec, off + 4, inode.flags);
                    sec[off + 8..off + 44].copy_from_slice(&inode.name);
                    wr_u32(&mut sec, off + 44, inode.size_bytes);
                    wr_u32(&mut sec, off + 48, inode.start_sector);
                    wr_u32(&mut sec, off + 52, inode.alloc_sectors);
                    wr_u32(&mut sec, off + 56, inode.data_crc32);
                }
            }
            if blk_write(cap, 2 + s as u64, 1, &sec) < 0 {
                return Err(E_IO);
            }
        }
        self.data_gen = self.data_gen.saturating_add(1);
        let mut sb = [0u8; SECTOR];
        self.build_vfsw_super(&mut sb);
        if blk_write(cap, 0, 1, &sb) < 0 {
            return Err(E_IO);
        }
        if blk_write(cap, 1, 1, &sb) < 0 {
            return Err(E_IO);
        }
        Ok(())
    }

    fn strip_data_prefix<'a>(path: &'a [u8]) -> Option<&'a [u8]> {
        if path.len() > 6 && &path[0..6] == b"/data/" {
            let rel = &path[6..];
            if rel.is_empty() || rel.len() > 35 || rel[0] == b'/' || rel[rel.len() - 1] == b'/' {
                return None;
            }
            // Reject control bytes, NUL, `..` traversal, and `//`.
            for i in 0..rel.len() {
                let c = rel[i];
                if c < 0x20 || c >= 0x7f {
                    return None;
                }
                if i + 1 < rel.len() {
                    if c == b'.' && rel[i + 1] == b'.' {
                        return None;
                    }
                    if c == b'/' && rel[i + 1] == b'/' {
                        return None;
                    }
                }
            }
            return Some(rel);
        }
        None
    }

    /// True when `path` targets the V-Mail private storage namespace (`/data/vmail` or `/data/vmail/...`).
    fn is_vmail_private_path(path: &[u8]) -> bool {
        // Includes the bare `/data/vmail/` form (previously slipped past the ACL).
        libveltrix::vmail_crypto::vfs_path_is_vmail_private(path)
    }

    /// True when `path` targets the Federation private storage namespace (`/data/fed` or `/data/fed/...`).
    fn is_fed_private_path(path: &[u8]) -> bool {
        vfs_path_is_fed_private(path)
    }

    /// True when `path` targets the AURUM IV private storage namespace (`/data/aurum` or `/data/aurum/...`).
    fn is_aurum_private_path(path: &[u8]) -> bool {
        vfs_path_is_aurum_private(path)
    }

    fn svc_owner_pid(name: &[u8]) -> Option<u32> {
        for slot in 0..16usize {
            let mut si = SvcInfo::empty();
            if sysinfo_service(slot, &mut si) == E_OK && si.used != 0 {
                let nlen = (si.name_len as usize).min(si.name.len());
                if &si.name[..nlen] == name {
                    return Some(si.owner_pid);
                }
            }
        }
        None
    }

    /// Query kernel-verified live owner PID of `"veltrix.vmail"` / `"veltrix.federation"` / `"veltrix.aurum"` via `SYS_SYSINFO`.
    /// Because only `v_init`-spawned trusted services hold `RIGHT_SVC_REGISTER`,
    /// unprivileged apps can never impersonate them or access their private `/data/*` namespaces.
    fn check_namespace_acl(sender_pid: u32, path: &[u8]) -> bool {
        if Self::is_vmail_private_path(path) {
            return Self::svc_owner_pid(b"veltrix.vmail") == Some(sender_pid);
        }
        if Self::is_fed_private_path(path) {
            return Self::svc_owner_pid(b"veltrix.federation") == Some(sender_pid);
        }
        if Self::is_aurum_private_path(path) {
            return Self::svc_owner_pid(b"veltrix.aurum") == Some(sender_pid);
        }
        true
    }

    fn find_boot_entry(&self, path: &[u8]) -> Option<usize> {
        if !self.boot_ok {
            return None;
        }
        for i in 0..self.boot_count {
            if self.boot_entries[i].name_bytes() == path {
                return Some(i);
            }
        }
        None
    }

    fn find_data_inode(&self, rel: &[u8]) -> Option<usize> {
        if !self.data_ok || self.data_corrupt {
            return None;
        }
        for i in 0..MAX_DATA_INODES {
            if self.data_inodes[i].used && self.data_inodes[i].name_bytes() == rel {
                return Some(i);
            }
        }
        None
    }

    fn alloc_fd(&mut self, pid: u32, vol: VolKind, index: usize) -> Option<u32> {
        for i in 0..MAX_OPEN_FDS {
            if !self.fds[i].used {
                self.fds[i] = OpenFile {
                    used: true,
                    owner_pid: pid,
                    vol,
                    index,
                    cursor: 0,
                };
                return Some(i as u32);
            }
        }
        None
    }

    fn handle_open(&mut self, pid: u32, path: &[u8]) -> Result<(u32, u32, u32), i64> {
        if !Self::check_namespace_acl(pid, path) {
            return Err(E_PERM);
        }
        if let Some(rel) = Self::strip_data_prefix(path) {
            if self.data_corrupt {
                return Err(E_IO);
            }
            if !self.data_ok {
                return Err(E_NOTFOUND);
            }
            let Some(idx) = self.find_data_inode(rel) else {
                return Err(E_NOTFOUND);
            };
            let Some(fd) = self.alloc_fd(pid, VolKind::Data, idx) else {
                return Err(E_NOMEM);
            };
            let inode = self.data_inodes[idx];
            return Ok((fd, inode.size_bytes, inode.flags));
        }

        if let Some(idx) = self.find_boot_entry(path) {
            let Some(fd) = self.alloc_fd(pid, VolKind::Boot, idx) else {
                return Err(E_NOMEM);
            };
            let e = self.boot_entries[idx];
            return Ok((fd, e.size_bytes, e.flags | VFS_FLAG_READONLY));
        }

        Err(E_NOTFOUND)
    }

    fn handle_read_shm(
        &mut self,
        pid: u32,
        fd: u32,
        max_len: u32,
        shm_cap: u32,
    ) -> Result<u32, i64> {
        if shm_cap == CAP_NONE {
            return Err(E_BADCAP);
        }
        let fdi = fd as usize;
        if fdi >= MAX_OPEN_FDS || !self.fds[fdi].used || self.fds[fdi].owner_pid != pid {
            let _ = cap_close(shm_cap);
            return Err(E_INVAL);
        }
        let mut sinfo = ShmInfo::empty();
        if shm_info(shm_cap, &mut sinfo) != E_OK {
            let _ = cap_close(shm_cap);
            return Err(E_BADCAP);
        }
        let va = shm_map(shm_cap, 0, SHM_MAP_READ | SHM_MAP_WRITE);
        if va < 0 {
            let _ = cap_close(shm_cap);
            return Err(va);
        }
        let va_usize = va as usize;
        let shm_cap_bytes = sinfo.size_bytes as usize;
        let want = (max_len as usize).min(shm_cap_bytes);

        let f = self.fds[fdi];
        let (blk_cap, start_sec, file_size, expected_crc) = match f.vol {
            VolKind::Boot => {
                let Some(c) = self.blk_boot else {
                    let _ = shm_unmap(va_usize);
                    let _ = cap_close(shm_cap);
                    return Err(E_IO);
                };
                let e = self.boot_entries[f.index];
                (c, e.start_sector, e.size_bytes, e.data_crc32)
            }
            VolKind::Data => {
                let Some(c) = self.blk_data else {
                    let _ = shm_unmap(va_usize);
                    let _ = cap_close(shm_cap);
                    return Err(E_IO);
                };
                let inode = self.data_inodes[f.index];
                (c, inode.start_sector, inode.size_bytes, inode.data_crc32)
            }
            VolKind::None => {
                let _ = shm_unmap(va_usize);
                let _ = cap_close(shm_cap);
                return Err(E_INVAL);
            }
        };

        let cursor = f.cursor as usize;
        let fsize = file_size as usize;
        if cursor >= fsize || want == 0 {
            let _ = shm_unmap(va_usize);
            let _ = cap_close(shm_cap);
            return Ok(0);
        }
        let to_read = want.min(fsize - cursor);
        let dst = unsafe { core::slice::from_raw_parts_mut(va_usize as *mut u8, to_read) };

        let mut sec_buf = [0u8; 4 * SECTOR];
        let mut copied = 0usize;
        while copied < to_read {
            let abs_off = cursor + copied;
            let sec_off = abs_off / SECTOR;
            let in_sec = abs_off % SECTOR;
            let secs_left_in_req = ((to_read - copied) + in_sec + SECTOR - 1) / SECTOR;
            let chunk_secs = secs_left_in_req.min(4);
            if blk_read(
                blk_cap,
                start_sec as u64 + sec_off as u64,
                chunk_secs,
                &mut sec_buf[..chunk_secs * SECTOR],
            ) < 0
            {
                let _ = shm_unmap(va_usize);
                let _ = cap_close(shm_cap);
                return Err(E_IO);
            }
            let avail = chunk_secs * SECTOR - in_sec;
            let take = (to_read - copied).min(avail);
            dst[copied..copied + take].copy_from_slice(&sec_buf[in_sec..in_sec + take]);
            copied += take;
        }

        // Full-file integrity check when reading entire file from offset 0
        if cursor == 0 && to_read == fsize && fsize > 0 && expected_crc != 0 {
            let actual_crc = crc32(&dst[..to_read]);
            if actual_crc != expected_crc {
                let _ = shm_unmap(va_usize);
                let _ = cap_close(shm_cap);
                return Err(E_IO);
            }
        }

        self.fds[fdi].cursor = (cursor + copied) as u32;
        let _ = shm_unmap(va_usize);
        let _ = cap_close(shm_cap);
        Ok(copied as u32)
    }

    fn handle_write_shm(
        &mut self,
        pid: u32,
        fd: u32,
        len: u32,
        shm_cap: u32,
    ) -> Result<u32, i64> {
        if shm_cap == CAP_NONE {
            return Err(E_BADCAP);
        }
        let fdi = fd as usize;
        if fdi >= MAX_OPEN_FDS || !self.fds[fdi].used || self.fds[fdi].owner_pid != pid {
            let _ = cap_close(shm_cap);
            return Err(E_INVAL);
        }
        if self.fds[fdi].vol != VolKind::Data {
            let _ = cap_close(shm_cap);
            return Err(E_PERM);
        }
        if self.data_corrupt || !self.data_ok {
            let _ = cap_close(shm_cap);
            return Err(E_IO);
        }
        let Some(blk_cap) = self.blk_data else {
            let _ = cap_close(shm_cap);
            return Err(E_IO);
        };

        let mut sinfo = ShmInfo::empty();
        if shm_info(shm_cap, &mut sinfo) != E_OK {
            let _ = cap_close(shm_cap);
            return Err(E_BADCAP);
        }
        let write_len = len as usize;
        if write_len > sinfo.size_bytes as usize || write_len > MAX_FILE_BYTES {
            let _ = cap_close(shm_cap);
            return Err(E_INVAL);
        }

        let va = shm_map(shm_cap, 0, SHM_MAP_READ);
        if va < 0 {
            let _ = cap_close(shm_cap);
            return Err(va);
        }
        let va_usize = va as usize;
        let src = unsafe { core::slice::from_raw_parts(va_usize as *const u8, write_len) };

        let idx = self.fds[fdi].index;
        let old_start = self.data_inodes[idx].start_sector;
        let old_alloc = self.data_inodes[idx].alloc_sectors;

        let need_secs = ((write_len + SECTOR - 1) / SECTOR) as u32;
        // Allocate new extent BEFORE freeing old extent (crash-safe copy-on-write style!)
        let new_start = if need_secs > 0 {
            match self.alloc_data_sectors(need_secs) {
                Some(s) => s,
                None => {
                    let _ = shm_unmap(va_usize);
                    let _ = cap_close(shm_cap);
                    return Err(E_NOSPC);
                }
            }
        } else {
            0
        };

        // Step 1: Write all data sectors first
        let mut sec_buf = [0u8; 4 * SECTOR];
        let mut written = 0usize;
        let mut sec_idx = 0u32;
        while written < write_len {
            let remain = write_len - written;
            let chunk_secs = ((remain + SECTOR - 1) / SECTOR).min(4);
            let chunk_bytes = remain.min(chunk_secs * SECTOR);
            sec_buf[..chunk_secs * SECTOR].fill(0);
            sec_buf[..chunk_bytes].copy_from_slice(&src[written..written + chunk_bytes]);
            if blk_write(
                blk_cap,
                new_start as u64 + sec_idx as u64,
                chunk_secs,
                &sec_buf[..chunk_secs * SECTOR],
            ) < 0
            {
                self.free_data_sectors(new_start, need_secs);
                let _ = shm_unmap(va_usize);
                let _ = cap_close(shm_cap);
                return Err(E_IO);
            }
            written += chunk_bytes;
            sec_idx += chunk_secs as u32;
        }

        let data_crc = if write_len > 0 { crc32(src) } else { 0 };

        // Step 2: Update inode & free old extent, then atomically commit metadata + superblocks
        self.data_inodes[idx].start_sector = new_start;
        self.data_inodes[idx].alloc_sectors = need_secs;
        self.data_inodes[idx].size_bytes = write_len as u32;
        self.data_inodes[idx].data_crc32 = data_crc;
        if old_alloc > 0 {
            self.free_data_sectors(old_start, old_alloc);
        }

        let flush_res = self.flush_data_metadata();
        let _ = shm_unmap(va_usize);
        let _ = cap_close(shm_cap);
        flush_res?;
        self.fds[fdi].cursor = write_len as u32;
        Ok(write_len as u32)
    }

    fn handle_create(&mut self, pid: u32, path: &[u8], is_dir: bool) -> i64 {
        if !Self::check_namespace_acl(pid, path) {
            return E_PERM;
        }
        let Some(rel) = Self::strip_data_prefix(path) else {
            return E_PERM; // Cannot create outside `/data/`
        };
        if self.data_corrupt {
            return E_IO;
        }
        if !self.data_ok {
            return E_NOTFOUND;
        }
        if self.find_data_inode(rel).is_some() {
            return E_EXISTS;
        }
        let mut slot = None;
        for i in 0..MAX_DATA_INODES {
            if !self.data_inodes[i].used {
                slot = Some(i);
                break;
            }
        }
        let Some(idx) = slot else {
            return E_NOSPC;
        };
        let mut inode = DataInode::empty();
        inode.used = true;
        inode.flags = if is_dir { VFS_FLAG_DIR } else { VFS_FLAG_FILE };
        inode.name[..rel.len()].copy_from_slice(rel);
        inode.name_len = rel.len();
        self.data_inodes[idx] = inode;
        match self.flush_data_metadata() {
            Ok(()) => E_OK,
            Err(e) => e,
        }
    }

    fn handle_unlink(&mut self, pid: u32, path: &[u8]) -> i64 {
        if !Self::check_namespace_acl(pid, path) {
            return E_PERM;
        }
        let Some(rel) = Self::strip_data_prefix(path) else {
            return E_PERM;
        };
        if self.data_corrupt {
            return E_IO;
        }
        let Some(idx) = self.find_data_inode(rel) else {
            return E_NOTFOUND;
        };
        let old_start = self.data_inodes[idx].start_sector;
        let old_alloc = self.data_inodes[idx].alloc_sectors;
        self.data_inodes[idx] = DataInode::empty();
        if old_alloc > 0 {
            self.free_data_sectors(old_start, old_alloc);
        }
        // Close any open FDs pointing to this unlinked inode
        for f in 0..MAX_OPEN_FDS {
            if self.fds[f].used && self.fds[f].vol == VolKind::Data && self.fds[f].index == idx {
                self.fds[f] = OpenFile::empty();
            }
        }
        match self.flush_data_metadata() {
            Ok(()) => E_OK,
            Err(e) => e,
        }
    }

    fn handle_listdir(&self, pid: u32, dir: &[u8], req_idx: u32, out_msg: &mut IpcMsg) -> i64 {
        if !Self::check_namespace_acl(pid, dir) {
            return E_PERM;
        }
        // Root listing "/" -> virtual mount points
        if dir == b"/" || dir.is_empty() {
            let roots: [&[u8]; 3] = [b"boot", b"bin", b"data"];
            let i = req_idx as usize;
            if i >= roots.len() {
                return E_NOTFOUND;
            }
            let name = roots[i];
            wr_u32(&mut out_msg.data, 0, 0);
            wr_u32(&mut out_msg.data, 4, VFS_FLAG_DIR);
            out_msg.data[8..8 + name.len()].copy_from_slice(name);
            out_msg.len = (8 + name.len()) as u32;
            return E_OK;
        }

        if dir == b"/data" || dir == b"/data/" {
            if self.data_corrupt {
                return E_IO;
            }
            let is_vmail_owner = Self::check_namespace_acl(pid, b"/data/vmail");
            let is_fed_owner = Self::check_namespace_acl(pid, b"/data/fed");
            let is_aurum_owner = Self::check_namespace_acl(pid, b"/data/aurum");
            let mut seen = 0u32;
            for i in 0..MAX_DATA_INODES {
                if self.data_inodes[i].used {
                    let n = self.data_inodes[i].name_bytes();
                    // Hide private `/data/vmail/*`, `/data/fed/*`, and `/data/aurum/*` files from non-owner callers.
                    if !is_vmail_owner
                        && (n == b"vmail" || (n.len() >= 6 && &n[0..6] == b"vmail/"))
                    {
                        continue;
                    }
                    if !is_fed_owner
                        && (n == b"fed" || (n.len() >= 4 && &n[0..4] == b"fed/"))
                    {
                        continue;
                    }
                    if !is_aurum_owner
                        && (n == b"aurum" || (n.len() >= 6 && &n[0..6] == b"aurum/"))
                    {
                        continue;
                    }
                    if seen == req_idx {
                        let nlen = n.len().min(36);
                        wr_u32(&mut out_msg.data, 0, self.data_inodes[i].size_bytes);
                        wr_u32(&mut out_msg.data, 4, self.data_inodes[i].flags);
                        out_msg.data[8..8 + nlen].copy_from_slice(&n[..nlen]);
                        out_msg.len = (8 + nlen) as u32;
                        return E_OK;
                    }
                    seen += 1;
                }
            }
            return E_NOTFOUND;
        }

        if dir == b"/data/vmail" || dir == b"/data/vmail/" {
            if self.data_corrupt {
                return E_IO;
            }
            let mut seen = 0u32;
            for i in 0..MAX_DATA_INODES {
                if self.data_inodes[i].used {
                    let n = self.data_inodes[i].name_bytes();
                    if n.len() > 6 && &n[0..6] == b"vmail/" {
                        if seen == req_idx {
                            let short = &n[6..];
                            let nlen = short.len().min(36);
                            wr_u32(&mut out_msg.data, 0, self.data_inodes[i].size_bytes);
                            wr_u32(&mut out_msg.data, 4, self.data_inodes[i].flags);
                            out_msg.data[8..8 + nlen].copy_from_slice(&short[..nlen]);
                            out_msg.len = (8 + nlen) as u32;
                            return E_OK;
                        }
                        seen += 1;
                    }
                }
            }
            return E_NOTFOUND;
        }

        if dir == b"/data/fed" || dir == b"/data/fed/" {
            if self.data_corrupt {
                return E_IO;
            }
            let mut seen = 0u32;
            for i in 0..MAX_DATA_INODES {
                if self.data_inodes[i].used {
                    let n = self.data_inodes[i].name_bytes();
                    if n.len() > 4 && &n[0..4] == b"fed/" {
                        if seen == req_idx {
                            let short = &n[4..];
                            let nlen = short.len().min(36);
                            wr_u32(&mut out_msg.data, 0, self.data_inodes[i].size_bytes);
                            wr_u32(&mut out_msg.data, 4, self.data_inodes[i].flags);
                            out_msg.data[8..8 + nlen].copy_from_slice(&short[..nlen]);
                            out_msg.len = (8 + nlen) as u32;
                            return E_OK;
                        }
                        seen += 1;
                    }
                }
            }
            return E_NOTFOUND;
        }

        if dir == b"/data/aurum" || dir == b"/data/aurum/" {
            if self.data_corrupt {
                return E_IO;
            }
            let mut seen = 0u32;
            for i in 0..MAX_DATA_INODES {
                if self.data_inodes[i].used {
                    let n = self.data_inodes[i].name_bytes();
                    if n.len() > 6 && &n[0..6] == b"aurum/" {
                        if seen == req_idx {
                            let short = &n[6..];
                            let nlen = short.len().min(36);
                            wr_u32(&mut out_msg.data, 0, self.data_inodes[i].size_bytes);
                            wr_u32(&mut out_msg.data, 4, self.data_inodes[i].flags);
                            out_msg.data[8..8 + nlen].copy_from_slice(&short[..nlen]);
                            out_msg.len = (8 + nlen) as u32;
                            return E_OK;
                        }
                        seen += 1;
                    }
                }
            }
            return E_NOTFOUND;
        }

        // Boot volume prefix match (`/boot`, `/bin`)
        let prefix: &[u8] = if dir == b"/boot" || dir == b"/boot/" {
            b"/boot/"
        } else if dir == b"/bin" || dir == b"/bin/" {
            b"/bin/"
        } else {
            return E_NOTFOUND;
        };

        let mut seen = 0u32;
        for i in 0..self.boot_count {
            let full = self.boot_entries[i].name_bytes();
            if full.len() > prefix.len() && &full[..prefix.len()] == prefix {
                if seen == req_idx {
                    let short = &full[prefix.len()..];
                    let nlen = short.len().min(36);
                    wr_u32(&mut out_msg.data, 0, self.boot_entries[i].size_bytes);
                    wr_u32(
                        &mut out_msg.data,
                        4,
                        self.boot_entries[i].flags | VFS_FLAG_READONLY,
                    );
                    out_msg.data[8..8 + nlen].copy_from_slice(&short[..nlen]);
                    out_msg.len = (8 + nlen) as u32;
                    return E_OK;
                }
                seen += 1;
            }
        }
        E_NOTFOUND
    }

    fn handle_stat(&self, pid: u32, path: &[u8], out_msg: &mut IpcMsg) -> i64 {
        if !Self::check_namespace_acl(pid, path) {
            return E_PERM;
        }
        if let Some(rel) = Self::strip_data_prefix(path) {
            if self.data_corrupt {
                return E_IO;
            }
            let Some(idx) = self.find_data_inode(rel) else {
                return E_NOTFOUND;
            };
            wr_u32(&mut out_msg.data, 0, self.data_inodes[idx].size_bytes);
            wr_u32(&mut out_msg.data, 4, self.data_inodes[idx].flags);
            wr_u32(&mut out_msg.data, 8, self.data_inodes[idx].data_crc32);
            out_msg.len = 12;
            return E_OK;
        }
        if let Some(idx) = self.find_boot_entry(path) {
            let e = self.boot_entries[idx];
            wr_u32(&mut out_msg.data, 0, e.size_bytes);
            wr_u32(&mut out_msg.data, 4, e.flags | VFS_FLAG_READONLY);
            wr_u32(&mut out_msg.data, 8, e.data_crc32);
            out_msg.len = 12;
            return E_OK;
        }
        E_NOTFOUND
    }
}

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let ep = ep_create();
    if ep < 0 {
        print("[svc:vfs] FAIL ep_create\n");
        exit(1);
    }
    let ep_cap = ep as u32;

    let vfs = unsafe { &mut *core::ptr::addr_of_mut!(VFS) };
    vfs.probe_block_caps();
    vfs.mount_boot();
    vfs.mount_data();

    if svc_register("veltrix.vfs", ep_cap) != E_OK {
        print("[svc:vfs] FAIL svc_register\n");
        exit(2);
    }
    print("[svc:vfs] online pid=");
    print_u64(getpid() as u64);
    print("\n");

    loop {
        let mut req = IpcMsg::empty();
        let rcap = ipc_recv(ep_cap, &mut req);
        if rcap < 0 {
            exit(3);
        }
        let mut rep = IpcMsg::empty();
        match req.tag {
            VFS_OP_OPEN => {
                let path = req.as_bytes();
                match vfs.handle_open(req.sender_pid, path) {
                    Ok((fd, size, flags)) => {
                        rep.tag = 0;
                        wr_u32(&mut rep.data, 0, fd);
                        wr_u32(&mut rep.data, 4, size);
                        wr_u32(&mut rep.data, 8, flags);
                        rep.len = 12;
                    }
                    Err(e) => rep.tag = e as u64,
                }
            }
            VFS_OP_READ_SHM => {
                let fd = rd_u32(&req.data, 0);
                let max_len = rd_u32(&req.data, 4);
                match vfs.handle_read_shm(req.sender_pid, fd, max_len, req.cap) {
                    Ok(n) => {
                        rep.tag = 0;
                        wr_u32(&mut rep.data, 0, n);
                        rep.len = 4;
                    }
                    Err(e) => rep.tag = e as u64,
                }
            }
            VFS_OP_WRITE_SHM => {
                let fd = rd_u32(&req.data, 0);
                let len = rd_u32(&req.data, 4);
                match vfs.handle_write_shm(req.sender_pid, fd, len, req.cap) {
                    Ok(n) => {
                        rep.tag = 0;
                        wr_u32(&mut rep.data, 0, n);
                        rep.len = 4;
                    }
                    Err(e) => rep.tag = e as u64,
                }
            }
            VFS_OP_SEEK => {
                let fd = rd_u32(&req.data, 0) as usize;
                let off = rd_u32(&req.data, 4);
                if fd < MAX_OPEN_FDS
                    && vfs.fds[fd].used
                    && vfs.fds[fd].owner_pid == req.sender_pid
                {
                    vfs.fds[fd].cursor = off;
                    rep.tag = 0;
                } else {
                    rep.tag = E_INVAL as u64;
                }
            }
            VFS_OP_CLOSE => {
                let fd = rd_u32(&req.data, 0) as usize;
                if fd < MAX_OPEN_FDS
                    && vfs.fds[fd].used
                    && vfs.fds[fd].owner_pid == req.sender_pid
                {
                    vfs.fds[fd] = OpenFile::empty();
                    rep.tag = 0;
                } else {
                    rep.tag = E_INVAL as u64;
                }
            }
            VFS_OP_LISTDIR => {
                let idx = rd_u32(&req.data, 0);
                let dlen = (req.len as usize).saturating_sub(4);
                let dir = &req.data[4..4 + dlen];
                let rc = vfs.handle_listdir(req.sender_pid, dir, idx, &mut rep);
                rep.tag = rc as u64;
            }
            VFS_OP_CREATE => {
                let rc = vfs.handle_create(req.sender_pid, req.as_bytes(), false);
                rep.tag = rc as u64;
            }
            VFS_OP_MKDIR => {
                let rc = vfs.handle_create(req.sender_pid, req.as_bytes(), true);
                rep.tag = rc as u64;
            }
            VFS_OP_UNLINK => {
                let rc = vfs.handle_unlink(req.sender_pid, req.as_bytes());
                rep.tag = rc as u64;
            }
            VFS_OP_STAT => {
                let rc = vfs.handle_stat(req.sender_pid, req.as_bytes(), &mut rep);
                rep.tag = rc as u64;
            }
            VFS_OP_SYNC => {
                let rc = if vfs.data_ok && !vfs.data_corrupt {
                    match vfs.flush_data_metadata() {
                        Ok(()) => E_OK,
                        Err(e) => e,
                    }
                } else {
                    E_OK
                };
                rep.tag = rc as u64;
            }
            VFS_OP_VOLUME_INFO => {
                rep.tag = 0;
                wr_u32(&mut rep.data, 0, vfs.boot_ok as u32);
                wr_u32(&mut rep.data, 4, vfs.boot_count as u32);
                wr_u32(&mut rep.data, 8, vfs.data_ok as u32);
                wr_u32(&mut rep.data, 12, vfs.data_corrupt as u32);
                wr_u64(&mut rep.data, 16, vfs.data_gen);
                rep.len = 24;
            }
            _ => {
                rep.tag = E_NOSYS as u64;
            }
        }
        if rcap > 0 {
            let _ = ipc_reply(rcap as u32, &rep);
        }
    }
}
