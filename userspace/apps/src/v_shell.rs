#![no_std]
#![no_main]

//! Foundation F06 — Real Userspace Interactive Shell (`v_shell`, loaded from `/bin/v_shell`).
//! Every command reads live kernel / V-FS / V-Init state — zero simulated/preset demo data.
//! Commands: help, version, ls, cat, ps, mem, uptime, services, run, clear,
//!           write, rm, mkdir, stat, sync, exit.

extern crate alloc;

use core::cell::UnsafeCell;
use core::ptr::{addr_of_mut, write_volatile};
use libveltrix::heap::CoalescingHeap;
use libveltrix::vmail_crypto::{
    derive_account_secret, derive_auth_verifier, derive_seal_key, id_slice,
    open_local_envelope, seal_local_envelope, seal_local_envelope_with_flags,
    unwrap_hpke_secret, valid_mailbox_id, valid_sni, wrap_hpke_secret, VMAIL_KDF_ROUNDS,
};
use libveltrix::*;
use veltrix_federation_sdk::hpke::{HpkePublicKey32, HpkeSecretKey, NativeHpkeEndpoint};
use veltrix_federation_sdk::SdkError;

#[global_allocator]
static HEAP: CoalescingHeap<{ 96 * 1024 }> = CoalescingHeap::new();

const MAX_LINE: usize = 256;
const MIN_SECRET_LEN: usize = 8;
const MAX_SECRET_LEN: usize = 96;

/// Single-owner UART RX queue shared by top-level and nested prompts.
/// Bounds are enforced with checked indexing; `UnsafeCell` is only for static storage
/// (v_shell is single-threaded EL0 — no concurrent reentry into this queue).
struct RxQueue {
    buf: [u8; 64],
    pos: usize,
    len: usize,
    last_was_cr: bool,
}

impl RxQueue {
    const fn new() -> Self {
        Self {
            buf: [0; 64],
            pos: 0,
            len: 0,
            last_was_cr: false,
        }
    }

    fn next_byte(&mut self) -> u8 {
        loop {
            if self.pos < self.len {
                let b = self.buf[self.pos];
                self.pos += 1;
                return b;
            }
            let n = console_read(&mut self.buf[..], true);
            if n <= 0 {
                sleep_ms(10);
                continue;
            }
            self.pos = 0;
            self.len = (n as usize).min(self.buf.len());
        }
    }

    /// Read one line into `buf`. `echo=false` hides input (passwords). Over-long input is truncated
    /// and `overflow` reports it. Returns bytes stored (LF/CR terminated, CRLF = one line).
    fn read_line(&mut self, buf: &mut [u8], echo: bool, overflow: &mut bool) -> usize {
        let mut len = 0usize;
        *overflow = false;
        loop {
            let b = self.next_byte();
            let was_cr = self.last_was_cr;
            self.last_was_cr = b == b'\r';
            if b == b'\n' && was_cr {
                continue;
            }
            if b == b'\r' || b == b'\n' {
                print("\n");
                return len;
            } else if b == 0x08 || b == 0x7f {
                if len > 0 {
                    len -= 1;
                    if echo {
                        print("\x08 \x08");
                    }
                }
            } else if (0x20..0x7f).contains(&b) {
                if len < buf.len() {
                    buf[len] = b;
                    len += 1;
                    if echo {
                        print_bytes(&[b]);
                    }
                } else {
                    *overflow = true;
                }
            }
        }
    }
}

struct SyncUnsafeCell<T>(UnsafeCell<T>);
// SAFETY: v_shell never shares this across threads; EL0 process is single-threaded.
unsafe impl<T> Sync for SyncUnsafeCell<T> {}

static RX: SyncUnsafeCell<RxQueue> = SyncUnsafeCell(UnsafeCell::new(RxQueue::new()));

fn with_rx<R>(f: impl FnOnce(&mut RxQueue) -> R) -> R {
    // SAFETY: exclusive access — shell is single-threaded and does not re-enter via IRQ handlers.
    f(unsafe { &mut *RX.0.get() })
}

fn read_line(buf: &mut [u8], echo: bool, overflow: &mut bool) -> usize {
    with_rx(|rx| rx.read_line(buf, echo, overflow))
}

fn wipe(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe { write_volatile(b, 0) };
    }
}

/// Print untrusted (decrypted) text with control characters neutralised (no terminal-escape injection).
fn print_safe(bytes: &[u8]) {
    for &b in bytes {
        if b == b'\n' || (b >= 0x20 && b < 0x7f) {
            print_bytes(&[b]);
        } else {
            print_bytes(b"?");
        }
    }
}

fn trim_ascii(s: &[u8]) -> &[u8] {
    let mut start = 0;
    let mut end = s.len();
    while start < end && (s[start] == b' ' || s[start] == b'\t' || s[start] == b'\r' || s[start] == b'\n') {
        start += 1;
    }
    while end > start && (s[end - 1] == b' ' || s[end - 1] == b'\t' || s[end - 1] == b'\r' || s[end - 1] == b'\n') {
        end -= 1;
    }
    &s[start..end]
}

fn split_first(s: &[u8]) -> (&[u8], &[u8]) {
    let s = trim_ascii(s);
    if let Some(pos) = s.iter().position(|&b| b == b' ' || b == b'\t') {
        (&s[..pos], trim_ascii(&s[pos + 1..]))
    } else {
        (s, b"")
    }
}

fn cmd_help() {
    print("Veltrix V-Shell 0.1.0 (Awakening Alpha — live system state):\n");
    print("  help                       show this help\n");
    print("  version | uname            kernel version & architecture\n");
    print("  ls [dir]                   list directory (/, /boot, /bin, /data)\n");
    print("  cat <path>                 read & print file via V-FS + V-SHM\n");
    print("  write <path> <text>        create/write file on /data\n");
    print("  cp <src> <dst>             copy file via zero-copy V-SHM\n");
    print("  mv <src> <dst>             move/rename file on /data\n");
    print("  rm <path>                  delete file on /data\n");
    print("  mkdir <path>               create directory on /data\n");
    print("  stat <path>                file metadata & CRC32\n");
    print("  sync                       flush persistent data volume\n");
    print("  pkg list|install|run|uninstall  native app package manager\n");
    print("  config show|get|set        persistent /data/etc/system.conf\n");
    print("  net info|ping|arp|udp|http live VirtIO-Net TCP/IP stack\n");
    print("  dmesg | log dump|stats|write|persist  syslog & diagnostics\n");
    print("  vmail <subcmd>             local sealed mail, offline (try 'vmail help')\n");
    print("  ps | mem | uptime | services | run <path> | clear | exit\n");
}

fn cmd_version() {
    let mut vi = VersionInfo::empty();
    if sysinfo_version(&mut vi) == E_OK {
        print("Veltrix OS ");
        print(cstr_slice(&vi.version));
        print(" (");
        print(cstr_slice(&vi.codename));
        print(") arch=");
        print(cstr_slice(&vi.arch));
        print(" pid=");
        print_u64(getpid() as u64);
        print("\n");
    } else {
        print("version: sysinfo failed\n");
    }
}

fn cmd_uptime() {
    let ms = uptime_ms();
    print("uptime: ");
    print_u64(ms);
    print(" ms (");
    print_u64(ms / 1000);
    print(" s)\n");
}

fn cmd_mem() {
    let mut mi = MemInfo::empty();
    if sysinfo_mem(&mut mi) == E_OK {
        let used_pages = mi.total_pages.saturating_sub(mi.free_pages);
        let total_kib = (mi.total_pages * mi.page_size) / 1024;
        let free_kib = (mi.free_pages * mi.page_size) / 1024;
        let used_kib = (used_pages * mi.page_size) / 1024;
        print("PMM: total=");
        print_u64(total_kib);
        print(" KiB used=");
        print_u64(used_kib);
        print(" KiB free=");
        print_u64(free_kib);
        print(" KiB (pages=");
        print_u64(mi.free_pages);
        print("/");
        print_u64(mi.total_pages);
        print(")\n");
        print("SHM: objects=");
        print_u64(mi.shm_objects as u64);
        print(" pages=");
        print_u64(mi.shm_pages as u64);
        print(" | active procs=");
        print_u64(mi.active_procs as u64);
        print(" threads=");
        print_u64(mi.active_threads as u64);
        print("\n");
    } else {
        print("mem: sysinfo failed\n");
    }
}

fn cmd_ps() {
    print("PID   STATE    TICKS    NAME\n");
    for slot in 0..32usize {
        let mut pi = ProcInfo::empty();
        if sysinfo_proc(slot, &mut pi) == E_OK && pi.state != 0 {
            print_u64(pi.pid as u64);
            print("     ");
            match pi.state {
                1 => print("ALIVE   "),
                2 => print("EXITED  "),
                3 => print("FAULTED "),
                _ => print("?       "),
            }
            print(" ");
            print_u64(pi.run_ticks);
            print("        ");
            print(cstr_slice(&pi.name));
            print("\n");
        }
    }
}

fn cmd_services() {
    print("SERVICE              OWNER_PID\n");
    let mut any = false;
    for slot in 0..16usize {
        let mut si = SvcInfo::empty();
        if sysinfo_service(slot, &mut si) == E_OK && si.used != 0 {
            any = true;
            let nlen = (si.name_len as usize).min(si.name.len());
            if let Ok(s) = core::str::from_utf8(&si.name[..nlen]) {
                print(s);
            }
            print("  pid=");
            print_u64(si.owner_pid as u64);
            print("\n");
        }
    }
    if !any {
        print("(none)\n");
    }
}

fn cmd_ls(vfs_ep: u32, arg: &[u8]) {
    let dir = if arg.is_empty() {
        "/"
    } else {
        core::str::from_utf8(arg).unwrap_or("/")
    };
    let mut idx = 0u32;
    let mut count = 0u32;
    let mut name_buf = [0u8; 40];
    while let Ok((nlen, size, flags)) = vfs_listdir(vfs_ep, dir, idx, &mut name_buf) {
        if (flags & VFS_FLAG_DIR) != 0 {
            print("d ");
        } else if (flags & VFS_FLAG_EXEC) != 0 {
            print("x ");
        } else {
            print("- ");
        }
        print_u64(size as u64);
        print(" ");
        if let Ok(name) = core::str::from_utf8(&name_buf[..nlen]) {
            print(name);
        }
        print("\n");
        idx += 1;
        count += 1;
    }
    if count == 0 {
        print("(empty or not found)\n");
    }
}

fn cmd_cat(vfs_ep: u32, arg: &[u8]) {
    let Ok(path) = core::str::from_utf8(arg) else {
        print("cat: invalid path\n");
        return;
    };
    if path.is_empty() {
        print("usage: cat <path>\n");
        return;
    }
    let Ok((fd, size, _flags)) = vfs_open(vfs_ep, path) else {
        print("cat: not found: ");
        print(path);
        print("\n");
        return;
    };
    if size == 0 {
        let _ = vfs_close(vfs_ep, fd);
        return;
    }
    let read_size = (size as usize).min(16 * 1024);
    let shm = shm_create(read_size);
    if shm < 0 {
        let _ = vfs_close(vfs_ep, fd);
        print("cat: shm_create failed\n");
        return;
    }
    let shm_cap = shm as u32;
    let va = shm_map(shm_cap, 0, SHM_MAP_READ | SHM_MAP_WRITE);
    if va < 0 {
        let _ = cap_close(shm_cap);
        let _ = vfs_close(vfs_ep, fd);
        print("cat: shm_map failed\n");
        return;
    }
    match vfs_read_shm(vfs_ep, fd, read_size as u32, shm_cap) {
        Ok(got) => {
            let slice = unsafe { core::slice::from_raw_parts(va as *const u8, got as usize) };
            print_bytes(slice);
            if got > 0 && slice[got as usize - 1] != b'\n' {
                print("\n");
            }
        }
        Err(e) => {
            print("cat: read error ");
            print_i64(e);
            print("\n");
        }
    }
    let _ = shm_unmap(va as usize);
    let _ = cap_close(shm_cap);
    let _ = vfs_close(vfs_ep, fd);
}

fn cmd_write(vfs_ep: u32, arg: &[u8]) {
    let (path_b, text_b) = split_first(arg);
    let Ok(path) = core::str::from_utf8(path_b) else {
        print("write: invalid path\n");
        return;
    };
    if path.is_empty() {
        print("usage: write <path> <text>\n");
        return;
    }
    let cr = vfs_create(vfs_ep, path);
    if cr != E_OK && cr != E_EXISTS {
        print("write: create failed err=");
        print_i64(cr);
        print("\n");
        return;
    }
    let Ok((fd, _, _)) = vfs_open(vfs_ep, path) else {
        print("write: open failed\n");
        return;
    };
    let len = text_b.len().max(1);
    let shm = shm_create(len);
    if shm < 0 {
        let _ = vfs_close(vfs_ep, fd);
        return;
    }
    let shm_cap = shm as u32;
    let va = shm_map(shm_cap, 0, SHM_MAP_READ | SHM_MAP_WRITE);
    if va >= 0 {
        unsafe {
            core::ptr::copy_nonoverlapping(text_b.as_ptr(), va as *mut u8, text_b.len());
        }
        match vfs_write_shm(vfs_ep, fd, text_b.len() as u32, shm_cap) {
            Ok(n) => {
                print("wrote ");
                print_u64(n as u64);
                print(" bytes to ");
                print(path);
                print("\n");
            }
            Err(e) => {
                print("write: failed err=");
                print_i64(e);
                print("\n");
            }
        }
        let _ = shm_unmap(va as usize);
    }
    let _ = cap_close(shm_cap);
    let _ = vfs_close(vfs_ep, fd);
}

fn cmd_rm(vfs_ep: u32, arg: &[u8]) {
    let Ok(path) = core::str::from_utf8(arg) else {
        return;
    };
    let rc = vfs_unlink(vfs_ep, path);
    if rc == E_OK {
        print("removed ");
        print(path);
        print("\n");
    } else {
        print("rm: failed err=");
        print_i64(rc);
        print("\n");
    }
}

fn cmd_mkdir(vfs_ep: u32, arg: &[u8]) {
    let Ok(path) = core::str::from_utf8(arg) else {
        return;
    };
    let rc = vfs_mkdir(vfs_ep, path);
    if rc == E_OK {
        print("mkdir ok: ");
        print(path);
        print("\n");
    } else {
        print("mkdir: failed err=");
        print_i64(rc);
        print("\n");
    }
}

fn cmd_stat(vfs_ep: u32, arg: &[u8]) {
    let req = IpcMsg::from_bytes(VFS_OP_STAT, arg);
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(vfs_ep, &req, &mut rep);
    if rc < 0 || rep.tag != 0 {
        print("stat: not found\n");
        return;
    }
    let size = u32::from_le_bytes([rep.data[0], rep.data[1], rep.data[2], rep.data[3]]);
    let flags = u32::from_le_bytes([rep.data[4], rep.data[5], rep.data[6], rep.data[7]]);
    let crc = u32::from_le_bytes([rep.data[8], rep.data[9], rep.data[10], rep.data[11]]);
    print("size=");
    print_u64(size as u64);
    print(" flags=");
    print_hex(flags as u64);
    print(" crc32=");
    print_hex(crc as u64);
    print("\n");
}

fn cmd_sync(vfs_ep: u32) {
    let mut req = IpcMsg::empty();
    req.tag = VFS_OP_SYNC;
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(vfs_ep, &req, &mut rep);
    if rc == E_OK && rep.tag == 0 {
        print("sync ok\n");
    } else {
        print("sync failed\n");
    }
}

fn cmd_run(init_ep: u32, arg: &[u8]) {
    let Ok(path) = core::str::from_utf8(arg) else {
        print("run: invalid path\n");
        return;
    };
    if path.is_empty() {
        print("usage: run <path>\n");
        return;
    }
    let req = IpcMsg::from_bytes(INIT_OP_RUN_ELF, path.as_bytes());
    let mut rep = IpcMsg::empty();
    let rc = ipc_call(init_ep, &req, &mut rep);
    if rc < 0 {
        print("run: ipc error ");
        print_i64(rc);
        print("\n");
        return;
    }
    if rep.tag != 0 {
        print("run: load/exec rejected err=");
        print_i64(rep.tag as i64);
        print("\n");
        return;
    }
    let pid = u32::from_le_bytes([rep.data[0], rep.data[1], rep.data[2], rep.data[3]]);
    let code = u32::from_le_bytes([rep.data[4], rep.data[5], rep.data[6], rep.data[7]]) as i32;
    let faulted = u32::from_le_bytes([rep.data[8], rep.data[9], rep.data[10], rep.data[11]]);
    print("[v_shell] ran ");
    print(path);
    print(" pid=");
    print_u64(pid as u64);
    print(" exit=");
    print_i64(code as i64);
    print(" faulted=");
    print_u64(faulted as u64);
    print("\n");
}

fn parse_ipv4(s: &[u8]) -> Option<[u8; 4]> {
    let mut out = [0u8; 4];
    let mut oct = 0usize;
    let mut val = 0u32;
    let mut has_digit = false;
    for &b in s {
        if b == b'.' {
            if !has_digit || oct >= 3 || val > 255 {
                return None;
            }
            out[oct] = val as u8;
            oct += 1;
            val = 0;
            has_digit = false;
        } else if b >= b'0' && b <= b'9' {
            val = val * 10 + (b - b'0') as u32;
            has_digit = true;
            if val > 255 {
                return None;
            }
        } else {
            return None;
        }
    }
    if oct != 3 || !has_digit || val > 255 {
        return None;
    }
    out[3] = val as u8;
    Some(out)
}

fn parse_u64(s: &[u8]) -> Option<u64> {
    if s.is_empty() {
        return None;
    }
    let mut v = 0u64;
    for &b in s {
        if b < b'0' || b > b'9' {
            return None;
        }
        v = v.checked_mul(10)?.checked_add((b - b'0') as u64)?;
    }
    Some(v)
}

fn parse_u16(s: &[u8]) -> Option<u16> {
    if s.is_empty() {
        return None;
    }
    let mut v = 0u32;
    for &b in s {
        if b < b'0' || b > b'9' {
            return None;
        }
        v = v * 10 + (b - b'0') as u32;
        if v > 65535 {
            return None;
        }
    }
    Some(v as u16)
}

fn vfs_copy_file(vfs_ep: u32, src: &str, dst: &str, verify_elf: bool) -> Result<usize, i64> {
    let (size, _, _) = vfs_stat(vfs_ep, src)?;
    if size == 0 || size > 64 * 1024 {
        return Err(E_INVAL);
    }
    let (fd, _, _) = vfs_open(vfs_ep, src)?;
    let shm_sz = ((size as usize) + 4095) & !4095;
    let shm = shm_create(shm_sz);
    if shm <= 0 {
        let _ = vfs_close(vfs_ep, fd);
        return Err(E_NOMEM);
    }
    let shm_cap = shm as u32;
    let n = vfs_read_shm(vfs_ep, fd, size, shm_cap);
    let _ = vfs_close(vfs_ep, fd);
    let nbytes = match n {
        Ok(v) if v > 0 => v as usize,
        Ok(_) => {
            let _ = cap_close(shm_cap);
            return Err(E_IO);
        }
        Err(e) => {
            let _ = cap_close(shm_cap);
            return Err(e);
        }
    };
    let va = shm_map(shm_cap, 0, SHM_MAP_READ);
    if va <= 0 {
        let _ = cap_close(shm_cap);
        return Err(E_FAULT);
    }
    let data = unsafe { core::slice::from_raw_parts(va as usize as *const u8, nbytes) };
    if verify_elf {
        // Validate ELF64 + AArch64 (EM_AARCH64=183) header before installing
        if data.len() < 64
            || data[0..4] != [0x7f, b'E', b'L', b'F']
            || data[4] != 2
            || u16::from_le_bytes([data[18], data[19]]) != 183
        {
            let _ = shm_unmap(va as usize);
            let _ = cap_close(shm_cap);
            return Err(E_INVAL);
        }
    }
    let wrc = vfs_write_file(vfs_ep, dst, data);
    let _ = shm_unmap(va as usize);
    let _ = cap_close(shm_cap);
    if wrc < 0 {
        return Err(wrc);
    }
    Ok(nbytes)
}

fn cmd_cp(vfs_ep: u32, arg: &[u8]) {
    let (src_b, dst_b) = split_first(arg);
    let (Ok(src), Ok(dst)) = (core::str::from_utf8(src_b), core::str::from_utf8(dst_b)) else {
        print("usage: cp <src> <dst>\n");
        return;
    };
    if src.is_empty() || dst.is_empty() {
        print("usage: cp <src> <dst>\n");
        return;
    }
    match vfs_copy_file(vfs_ep, src, dst, false) {
        Ok(n) => {
            print("copied ");
            print_u64(n as u64);
            print(" bytes: ");
            print(src);
            print(" -> ");
            print(dst);
            print("\n");
        }
        Err(e) => {
            print("cp failed err=");
            print_i64(e);
            print("\n");
        }
    }
}

fn cmd_mv(vfs_ep: u32, arg: &[u8]) {
    let (src_b, dst_b) = split_first(arg);
    let (Ok(src), Ok(dst)) = (core::str::from_utf8(src_b), core::str::from_utf8(dst_b)) else {
        print("usage: mv <src> <dst>\n");
        return;
    };
    if src.is_empty() || dst.is_empty() {
        print("usage: mv <src> <dst>\n");
        return;
    }
    match vfs_copy_file(vfs_ep, src, dst, false) {
        Ok(n) => {
            let _ = vfs_unlink(vfs_ep, src);
            print("moved ");
            print_u64(n as u64);
            print(" bytes: ");
            print(src);
            print(" -> ");
            print(dst);
            print("\n");
        }
        Err(e) => {
            print("mv failed err=");
            print_i64(e);
            print("\n");
        }
    }
}

fn ensure_default_config(vfs_ep: u32) {
    if vfs_stat(vfs_ep, "/data/etc/system.conf").is_err() {
        let _ = vfs_mkdir(vfs_ep, "/data/etc");
        let def = b"hostname=veltrix-alpha\nip=10.0.2.15\ngateway=10.0.2.2\nnetmask=255.255.255.0\nlog_level=info\n";
        let _ = vfs_write_file(vfs_ep, "/data/etc/system.conf", def);
        let _ = vfs_sync(vfs_ep);
    }
}

fn read_small_file(vfs_ep: u32, path: &str, out: &mut [u8]) -> usize {
    let Ok((fd, _, _)) = vfs_open(vfs_ep, path) else {
        return 0;
    };
    let shm = shm_create(4096);
    if shm <= 0 {
        let _ = vfs_close(vfs_ep, fd);
        return 0;
    }
    let n = vfs_read_shm(vfs_ep, fd, out.len().min(4096) as u32, shm as u32);
    let _ = vfs_close(vfs_ep, fd);
    let mut got = 0usize;
    if let Ok(cnt) = n {
        if cnt > 0 {
            let va = shm_map(shm as u32, 0, SHM_MAP_READ);
            if va > 0 {
                got = (cnt as usize).min(out.len());
                unsafe {
                    core::ptr::copy_nonoverlapping(va as usize as *const u8, out.as_mut_ptr(), got);
                }
                let _ = shm_unmap(va as usize);
            }
        }
    }
    let _ = cap_close(shm as u32);
    got
}

fn cmd_config(vfs_ep: u32, log_ep: Option<u32>, arg: &[u8]) {
    ensure_default_config(vfs_ep);
    let (sub, rest) = split_first(arg);
    let mut buf = [0u8; 512];
    let n = read_small_file(vfs_ep, "/data/etc/system.conf", &mut buf);
    match sub {
        b"" | b"show" => {
            print_bytes(&buf[..n]);
        }
        b"get" => {
            let key = trim_ascii(rest);
            let mut pos = 0usize;
            while pos < n {
                let end = buf[pos..n].iter().position(|&b| b == b'\n').map(|p| pos + p).unwrap_or(n);
                let line = &buf[pos..end];
                if let Some(eq) = line.iter().position(|&b| b == b'=') {
                    if &line[..eq] == key {
                        print_bytes(&line[eq + 1..]);
                        print("\n");
                        return;
                    }
                }
                pos = end + 1;
            }
            print("config: key not found\n");
        }
        b"set" => {
            let (key, val) = split_first(rest);
            if key.is_empty() || val.is_empty() {
                print("usage: config set <key> <value>\n");
                return;
            }
            let mut out = [0u8; 512];
            let mut opos = 0usize;
            let mut replaced = false;
            let mut pos = 0usize;
            while pos < n {
                let end = buf[pos..n].iter().position(|&b| b == b'\n').map(|p| pos + p).unwrap_or(n);
                let line = &buf[pos..end];
                if !line.is_empty() {
                    if let Some(eq) = line.iter().position(|&b| b == b'=') {
                        if &line[..eq] == key {
                            for &b in key { if opos < out.len() { out[opos] = b; opos += 1; } }
                            if opos < out.len() { out[opos] = b'='; opos += 1; }
                            for &b in val { if opos < out.len() { out[opos] = b; opos += 1; } }
                            if opos < out.len() { out[opos] = b'\n'; opos += 1; }
                            replaced = true;
                        } else {
                            for &b in line { if opos < out.len() { out[opos] = b; opos += 1; } }
                            if opos < out.len() { out[opos] = b'\n'; opos += 1; }
                        }
                    }
                }
                pos = end + 1;
            }
            if !replaced {
                for &b in key { if opos < out.len() { out[opos] = b; opos += 1; } }
                if opos < out.len() { out[opos] = b'='; opos += 1; }
                for &b in val { if opos < out.len() { out[opos] = b; opos += 1; } }
                if opos < out.len() { out[opos] = b'\n'; opos += 1; }
            }
            if vfs_write_file(vfs_ep, "/data/etc/system.conf", &out[..opos]) >= 0 {
                let _ = vfs_sync(vfs_ep);
                print("[config] saved ");
                print_bytes(key);
                print("=");
                print_bytes(val);
                print("\n");
                if let Some(lep) = log_ep {
                    let _ = syslog(lep, LOG_LEVEL_INFO, "config updated /data/etc/system.conf");
                }
            } else {
                print("config: write failed\n");
            }
        }
        _ => print("usage: config show | config get <k> | config set <k> <v>\n"),
    }
}

fn cmd_pkg(vfs_ep: u32, init_ep: u32, log_ep: Option<u32>, arg: &[u8]) {
    let (sub, rest) = split_first(arg);
    match sub {
        b"list" => {
            let mut db = [0u8; 512];
            let n = read_small_file(vfs_ep, "/data/etc/packages.db", &mut db);
            if n == 0 {
                print("(no packages installed)\n");
            } else {
                print("INSTALLED APPS:\n");
                print_bytes(&db[..n]);
            }
        }
        b"install" => {
            let (src_b, name_b) = split_first(rest);
            let (Ok(src), Ok(name)) = (core::str::from_utf8(src_b), core::str::from_utf8(name_b)) else {
                print("usage: pkg install <src_elf> <app_name>\n");
                return;
            };
            if src.is_empty() || name.is_empty() || name.len() > 20 {
                print("usage: pkg install <src_elf> <app_name>\n");
                return;
            }
            let _ = vfs_mkdir(vfs_ep, "/data/apps");
            let _ = vfs_mkdir(vfs_ep, "/data/etc");
            let mut dst = [0u8; 40];
            let prefix = b"/data/apps/";
            dst[..prefix.len()].copy_from_slice(prefix);
            dst[prefix.len()..prefix.len() + name.len()].copy_from_slice(name.as_bytes());
            let dst_str = core::str::from_utf8(&dst[..prefix.len() + name.len()]).unwrap_or("");
            match vfs_copy_file(vfs_ep, src, dst_str, true) {
                Ok(nbytes) => {
                    // Append to persistent /data/etc/packages.db (deduplicating existing name)
                    let mut db = [0u8; 512];
                    let old_n = read_small_file(vfs_ep, "/data/etc/packages.db", &mut db);
                    let mut new_db = [0u8; 512];
                    let mut npos = 0usize;
                    let mut pos = 0usize;
                    while pos < old_n {
                        let end = db[pos..old_n].iter().position(|&b| b == b'\n').map(|p| pos + p).unwrap_or(old_n);
                        let line = &db[pos..end];
                        if !line.is_empty() && line != name.as_bytes() {
                            for &b in line { if npos < new_db.len() { new_db[npos] = b; npos += 1; } }
                            if npos < new_db.len() { new_db[npos] = b'\n'; npos += 1; }
                        }
                        pos = end + 1;
                    }
                    for &b in name.as_bytes() { if npos < new_db.len() { new_db[npos] = b; npos += 1; } }
                    if npos < new_db.len() { new_db[npos] = b'\n'; npos += 1; }
                    let _ = vfs_write_file(vfs_ep, "/data/etc/packages.db", &new_db[..npos]);
                    let _ = vfs_sync(vfs_ep);
                    print("[pkg] installed ");
                    print(name);
                    print(" -> ");
                    print(dst_str);
                    print(" (");
                    print_u64(nbytes as u64);
                    print(" bytes)\n");
                    if let Some(lep) = log_ep {
                        let _ = syslog(lep, LOG_LEVEL_INFO, "pkg installed native ELF64 app");
                    }
                }
                Err(e) => {
                    print("[pkg] install rejected err=");
                    print_i64(e);
                    print("\n");
                }
            }
        }
        b"run" => {
            let name_b = trim_ascii(rest);
            if name_b.is_empty() || name_b.len() > 20 {
                print("usage: pkg run <app_name>\n");
                return;
            }
            let mut path = [0u8; 40];
            let prefix = b"/data/apps/";
            path[..prefix.len()].copy_from_slice(prefix);
            path[prefix.len()..prefix.len() + name_b.len()].copy_from_slice(name_b);
            cmd_run(init_ep, &path[..prefix.len() + name_b.len()]);
        }
        b"uninstall" => {
            let name_b = trim_ascii(rest);
            let Ok(name) = core::str::from_utf8(name_b) else {
                print("usage: pkg uninstall <app_name>\n");
                return;
            };
            if name.is_empty() || name.len() > 20 {
                print("usage: pkg uninstall <app_name>\n");
                return;
            }
            let mut path = [0u8; 40];
            let prefix = b"/data/apps/";
            path[..prefix.len()].copy_from_slice(prefix);
            path[prefix.len()..prefix.len() + name.len()].copy_from_slice(name.as_bytes());
            let path_str = core::str::from_utf8(&path[..prefix.len() + name.len()]).unwrap_or("");
            let _ = vfs_unlink(vfs_ep, path_str);
            let mut db = [0u8; 512];
            let old_n = read_small_file(vfs_ep, "/data/etc/packages.db", &mut db);
            let mut new_db = [0u8; 512];
            let mut npos = 0usize;
            let mut pos = 0usize;
            while pos < old_n {
                let end = db[pos..old_n].iter().position(|&b| b == b'\n').map(|p| pos + p).unwrap_or(old_n);
                let line = &db[pos..end];
                if !line.is_empty() && line != name.as_bytes() {
                    for &b in line { if npos < new_db.len() { new_db[npos] = b; npos += 1; } }
                    if npos < new_db.len() { new_db[npos] = b'\n'; npos += 1; }
                }
                pos = end + 1;
            }
            let _ = vfs_write_file(vfs_ep, "/data/etc/packages.db", &new_db[..npos]);
            let _ = vfs_sync(vfs_ep);
            print("[pkg] uninstalled ");
            print(name);
            print("\n");
            if let Some(lep) = log_ep {
                let _ = syslog(lep, LOG_LEVEL_INFO, "pkg uninstalled app");
            }
        }
        _ => print("usage: pkg list | install <src> <name> | run <name> | uninstall <name>\n"),
    }
}

fn cmd_net(net_ep: Option<u32>, arg: &[u8]) {
    let Some(ep) = net_ep else {
        print("net: veltrix.net service not online\n");
        return;
    };
    let (sub, rest) = split_first(arg);
    match sub {
        b"" | b"info" => {
            let req = IpcMsg::from_bytes(NET_OP_INFO, b"");
            let mut rep = IpcMsg::empty();
            if ipc_call(ep, &req, &mut rep) == E_OK && rep.tag == 0 {
                print("[net] ");
                print_bytes(rep.as_bytes());
                print("\n");
            } else {
                print("net: info failed\n");
            }
        }
        b"arp" => {
            let req = IpcMsg::from_bytes(NET_OP_ARP_LIST, b"");
            let mut rep = IpcMsg::empty();
            if ipc_call(ep, &req, &mut rep) == E_OK && rep.tag == 0 {
                print("[net] arp: ");
                print_bytes(rep.as_bytes());
                print("\n");
            } else {
                print("net: arp failed\n");
            }
        }
        b"ping" => {
            let Some(ip) = parse_ipv4(trim_ascii(rest)) else {
                print("usage: net ping <a.b.c.d>\n");
                return;
            };
            let mut req = IpcMsg::empty();
            req.tag = NET_OP_PING;
            req.data[0..4].copy_from_slice(&ip);
            req.data[4..6].copy_from_slice(&1u16.to_le_bytes());
            req.len = 6;
            let mut rep = IpcMsg::empty();
            if ipc_call(ep, &req, &mut rep) == E_OK && rep.tag == 0 && rep.len >= 8 {
                let rtt = u64::from_le_bytes([
                    rep.data[0], rep.data[1], rep.data[2], rep.data[3],
                    rep.data[4], rep.data[5], rep.data[6], rep.data[7],
                ]);
                print("[net] PING ");
                print_bytes(trim_ascii(rest));
                print(" reply rtt=");
                print_u64(rtt);
                print(" ms\n");
            } else {
                print("[net] PING timeout\n");
            }
        }
        b"udp" => {
            let (ip_b, rest2) = split_first(rest);
            let (port_b, msg_b) = split_first(rest2);
            let (Some(ip), Some(port)) = (parse_ipv4(ip_b), parse_u16(port_b)) else {
                print("usage: net udp <a.b.c.d> <port> <msg>\n");
                return;
            };
            let mut req = IpcMsg::empty();
            req.tag = NET_OP_UDP_ECHO;
            req.data[0..4].copy_from_slice(&ip);
            req.data[4..6].copy_from_slice(&port.to_be_bytes());
            let mlen = msg_b.len().min(42);
            req.data[6..6 + mlen].copy_from_slice(&msg_b[..mlen]);
            req.len = (6 + mlen) as u32;
            let mut rep = IpcMsg::empty();
            if ipc_call(ep, &req, &mut rep) == E_OK && rep.tag == 0 {
                print("[net] UDP reply: ");
                print_bytes(rep.as_bytes());
                print("\n");
            } else {
                print("[net] UDP timeout\n");
            }
        }
        b"http" => {
            let (ip_b, rest2) = split_first(rest);
            let (port_b, path_b) = split_first(rest2);
            let (Some(ip), Some(port)) = (parse_ipv4(ip_b), parse_u16(port_b)) else {
                print("usage: net http <a.b.c.d> <port> <path>\n");
                return;
            };
            let path = if path_b.is_empty() { b"/" as &[u8] } else { path_b };
            let shm = shm_create(4096);
            let mut req = IpcMsg::empty();
            req.tag = NET_OP_TCP_HTTP;
            req.cap = if shm > 0 { shm as u32 } else { CAP_NONE };
            req.data[0..4].copy_from_slice(&ip);
            req.data[4..6].copy_from_slice(&port.to_be_bytes());
            let plen = path.len().min(42);
            req.data[6..6 + plen].copy_from_slice(&path[..plen]);
            req.len = (6 + plen) as u32;
            let mut rep = IpcMsg::empty();
            if ipc_call(ep, &req, &mut rep) == E_OK && rep.tag == 0 && rep.len >= 4 {
                let n = u32::from_le_bytes([rep.data[0], rep.data[1], rep.data[2], rep.data[3]]) as usize;
                print("[net] HTTP OK bytes=");
                print_u64(n as u64);
                print("\n");
                if shm > 0 {
                    let va = shm_map(shm as u32, 0, SHM_MAP_READ);
                    if va > 0 {
                        let slice = unsafe { core::slice::from_raw_parts(va as usize as *const u8, n.min(512)) };
                        print_bytes(slice);
                        print("\n");
                        let _ = shm_unmap(va as usize);
                    }
                }
            } else {
                print("[net] HTTP failed\n");
            }
            if shm > 0 {
                let _ = cap_close(shm as u32);
            }
        }
        b"cfg" => {
            // net cfg <ip> <gw> <mask>  (static addressing; used for direct VM-to-VM links)
            let (ip_b, r2) = split_first(rest);
            let (gw_b, mask_b) = split_first(r2);
            let (Some(ip), Some(gw), Some(mask)) =
                (parse_ipv4(ip_b), parse_ipv4(gw_b), parse_ipv4(trim_ascii(mask_b)))
            else {
                print("usage: net cfg <ip> <gw> <mask>\n");
                return;
            };
            let mut req = IpcMsg::empty();
            req.tag = NET_OP_SET_CFG;
            req.data[0..4].copy_from_slice(&ip);
            req.data[4..8].copy_from_slice(&gw);
            req.data[8..12].copy_from_slice(&mask);
            req.len = 12;
            let mut rep = IpcMsg::empty();
            if ipc_call(ep, &req, &mut rep) == E_OK && rep.tag == 0 {
                print("[net] cfg applied\n");
            } else {
                print("[net] cfg failed\n");
            }
        }
        b"ubind" => {
            let Some(port) = parse_u16(trim_ascii(rest)) else {
                print("usage: net ubind <port>\n");
                return;
            };
            let mut req = IpcMsg::empty();
            req.tag = NET_OP_UDP_BIND;
            req.data[0..2].copy_from_slice(&port.to_be_bytes());
            req.len = 2;
            let mut rep = IpcMsg::empty();
            if ipc_call(ep, &req, &mut rep) == E_OK && rep.tag == 0 && rep.len >= 1 {
                print("[net] udp bound port=");
                print_u64(port as u64);
                print(" sock=");
                print_u64(rep.data[0] as u64);
                print("\n");
            } else {
                print("[net] udp bind failed (port busy or no free socket)\n");
            }
        }
        b"usend" => {
            // net usend <sock> <ip> <port> <msg>   (datagram <= 41 bytes, plaintext, unauthenticated)
            let (sock_b, r2) = split_first(rest);
            let (ip_b, r3) = split_first(r2);
            let (port_b, msg_b) = split_first(r3);
            let (Some(sock), Some(ip), Some(port)) =
                (parse_u16(sock_b), parse_ipv4(ip_b), parse_u16(port_b))
            else {
                print("usage: net usend <sock> <ip> <port> <msg>\n");
                return;
            };
            let mut req = IpcMsg::empty();
            req.tag = NET_OP_UDP_SENDTO;
            req.data[0] = sock as u8;
            req.data[1..5].copy_from_slice(&ip);
            req.data[5..7].copy_from_slice(&port.to_be_bytes());
            let mlen = msg_b.len().min(NET_UDP_MAX_PAYLOAD);
            req.data[7..7 + mlen].copy_from_slice(&msg_b[..mlen]);
            req.len = (7 + mlen) as u32;
            let mut rep = IpcMsg::empty();
            if ipc_call(ep, &req, &mut rep) == E_OK && rep.tag == 0 {
                print("[net] udp sent bytes=");
                print_u64(mlen as u64);
                print("\n");
            } else {
                print("[net] udp send failed\n");
            }
        }
        b"urecv" => {
            let (sock_b, ms_b) = split_first(rest);
            let Some(sock) = parse_u16(sock_b) else {
                print("usage: net urecv <sock> [timeout_ms]\n");
                return;
            };
            let ms = parse_u16(trim_ascii(ms_b)).unwrap_or(1000);
            let mut req = IpcMsg::empty();
            req.tag = NET_OP_UDP_RECV;
            req.data[0] = sock as u8;
            req.data[1..3].copy_from_slice(&ms.to_le_bytes());
            req.len = 3;
            let mut rep = IpcMsg::empty();
            if ipc_call(ep, &req, &mut rep) == E_OK && rep.tag == 0 && rep.len >= 6 {
                print("[net] udp recv from ");
                print_u64(rep.data[0] as u64);
                print(".");
                print_u64(rep.data[1] as u64);
                print(".");
                print_u64(rep.data[2] as u64);
                print(".");
                print_u64(rep.data[3] as u64);
                print(":");
                print_u64(u16::from_be_bytes([rep.data[4], rep.data[5]]) as u64);
                print(" data=");
                print_bytes(&rep.data[6..rep.len as usize]);
                print("\n");
            } else {
                print("[net] udp recv timeout\n");
            }
        }
        b"nlisten" => net_nlisten(ep, rest),
        b"naccept" => net_naccept(ep, rest),
        b"nconnect" => net_nconnect(ep, rest),
        b"nsend" => net_nsend(ep, rest),
        b"nrecv" => net_nrecv(ep, rest),
        b"nshut" => net_nshut(ep, rest),
        b"nclose" => net_nclose(ep, rest),
        b"nstats" => net_nstats(ep),
        b"uclose" => {
            let Some(sock) = parse_u16(trim_ascii(rest)) else {
                print("usage: net uclose <sock>\n");
                return;
            };
            let mut req = IpcMsg::empty();
            req.tag = NET_OP_UDP_CLOSE;
            req.data[0] = sock as u8;
            req.len = 1;
            let mut rep = IpcMsg::empty();
            if ipc_call(ep, &req, &mut rep) == E_OK && rep.tag == 0 {
                print("[net] udp closed\n");
            } else {
                print("[net] udp close failed\n");
            }
        }
        _ => print("usage: net info | ping <ip> | arp | udp <ip> <port> <msg> | http <ip> <port> <path> | cfg <ip> <gw> <mask> | ubind|usend|urecv|uclose (UDP datagrams)\n"),
    }
}

fn net_nlisten(ep: u32, rest: &[u8]) {
    let (kind, port_b) = split_first(rest);
    let Some(port) = parse_u16(trim_ascii(port_b)) else {
        print("usage: net nlisten tcp <port>\n");
        return;
    };
    if kind != b"tcp" {
        print("usage: net nlisten tcp <port>\n");
        return;
    }
    let Ok(h) = net_sock_create(ep, NET_PROTO_TCP) else {
        print("[net] tcp listen create failed\n");
        return;
    };
    if net_sock_bind(ep, h, [0, 0, 0, 0], port).is_err() || net_tcp_listen(ep, h, 1) != E_OK {
        let _ = net_sock_close(ep, h);
        print("[net] tcp listen failed\n");
        return;
    }
    print("[net] listen handle=");
    print_u64(h);
    print(" port=");
    print_u64(port as u64);
    print("\n");
}

fn net_naccept(ep: u32, rest: &[u8]) {
    let (hb, tb) = split_first(rest);
    let (Some(h), Some(tmo)) = (parse_u64(hb), parse_u16(trim_ascii(tb))) else {
        print("usage: net naccept <handle> <timeout_ms>\n");
        return;
    };
    match net_tcp_accept(ep, h, tmo) {
        Ok((ch, ip, port)) => {
            print("[net] accept handle=");
            print_u64(ch);
            print(" peer=");
            print_u64(ip[0] as u64);
            print(".");
            print_u64(ip[1] as u64);
            print(".");
            print_u64(ip[2] as u64);
            print(".");
            print_u64(ip[3] as u64);
            print(":");
            print_u64(port as u64);
            print("\n");
        }
        Err(_) => print("[net] tcp accept failed\n"),
    }
}

fn net_nconnect(ep: u32, rest: &[u8]) {
    let (ip_b, r2) = split_first(rest);
    let (port_b, tmo_b) = split_first(r2);
    let (Some(ip), Some(port), Some(tmo)) = (parse_ipv4(ip_b), parse_u16(port_b), parse_u16(trim_ascii(tmo_b))) else {
        print("usage: net nconnect <ip> <port> <timeout_ms>\n");
        return;
    };
    let Ok(h) = net_sock_create(ep, NET_PROTO_TCP) else {
        print("[net] tcp connect create failed\n");
        return;
    };
    if net_sock_bind(ep, h, [0, 0, 0, 0], 0).is_err() || net_tcp_connect(ep, h, ip, port, tmo) != E_OK {
        let _ = net_sock_close(ep, h);
        print("[net] tcp connect failed\n");
        return;
    }
    print("[net] connected handle=");
    print_u64(h);
    print("\n");
}

fn net_with_msg(ep: u32, h: u64, msg: &[u8], send: bool, tmo: u16) {
    let shm = shm_create(4096);
    if shm <= 0 {
        print("[net] tcp shm failed\n");
        return;
    }
    let cap = shm as u32;
    let va = shm_map(cap, 0, SHM_MAP_READ | SHM_MAP_WRITE);
    if va <= 0 {
        let _ = cap_close(cap);
        print("[net] tcp map failed\n");
        return;
    }
    let n = msg.len().min(64);
    if send {
        unsafe { core::ptr::copy_nonoverlapping(msg.as_ptr(), va as *mut u8, n); }
        let _ = shm_unmap(va as usize);
        match net_tcp_send_shm(ep, h, cap, 0, n as u32, tmo) {
            Ok(sent) => {
                print("[net] tcp sent bytes=");
                print_u64(sent as u64);
                print("\n");
            }
            Err(_) => print("[net] tcp send failed\n"),
        }
    } else {
        let _ = shm_unmap(va as usize);
        match net_tcp_recv_shm(ep, h, cap, 0, 64, tmo) {
            Ok(0) => {
                print("[net] tcp recv eof\n");
            }
            Ok(got) => {
                let va2 = shm_map(cap, 0, SHM_MAP_READ);
                print("[net] tcp recv data=");
                if va2 > 0 {
                    let slice = unsafe { core::slice::from_raw_parts(va2 as *const u8, got as usize) };
                    print_bytes(slice);
                    let _ = shm_unmap(va2 as usize);
                }
                print("\n");
            }
            Err(_) => print("[net] tcp recv failed\n"),
        }
    }
    let _ = cap_close(cap);
}

fn net_nsend(ep: u32, rest: &[u8]) {
    let (hb, msg) = split_first(rest);
    let Some(h) = parse_u64(hb) else {
        print("usage: net nsend <handle> <msg>\n");
        return;
    };
    net_with_msg(ep, h, trim_ascii(msg), true, 2000);
}

fn net_nrecv(ep: u32, rest: &[u8]) {
    let (hb, tb) = split_first(rest);
    let (Some(h), Some(tmo)) = (parse_u64(hb), parse_u16(trim_ascii(tb))) else {
        print("usage: net nrecv <handle> <timeout_ms>\n");
        return;
    };
    net_with_msg(ep, h, b"", false, tmo);
}

fn net_nshut(ep: u32, rest: &[u8]) {
    let Some(h) = parse_u64(trim_ascii(rest)) else {
        print("usage: net nshut <handle>\n");
        return;
    };
    if net_tcp_shutdown(ep, h, NET_SHUT_WR) == E_OK {
        print("[net] tcp shut_wr\n");
    } else {
        print("[net] tcp shut failed\n");
    }
}

fn net_nclose(ep: u32, rest: &[u8]) {
    let Some(h) = parse_u64(trim_ascii(rest)) else {
        print("usage: net nclose <handle>\n");
        return;
    };
    if net_sock_close(ep, h) == E_OK {
        print("[net] tcp closed\n");
    } else {
        print("[net] tcp close failed\n");
    }
}

fn net_nstats(ep: u32) {
    match net_daemon_stats(ep) {
        Ok(st) => {
            print("[net] stats socks=");
            print_u64(st.active_sockets as u64);
            print(" waiters=");
            print_u64(st.active_waiters as u64);
            print(" tcp_tx=");
            print_u64(st.tcp_tx_segs as u64);
            print(" tcp_rx=");
            print_u64(st.tcp_rx_segs as u64);
            print(" retrans=");
            print_u64(st.tcp_retrans as u64);
            print(" bad=");
            print_u64(st.bad_packets as u64);
            print("\n");
        }
        Err(_) => print("[net] stats failed\n"),
    }
}

fn print_hex_bytes(bs: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = [0u8; 2];
    for &b in bs {
        out[0] = HEX[(b >> 4) as usize];
        out[1] = HEX[(b & 0x0f) as usize];
        print_bytes(&out);
    }
}

fn cmd_rng() {
    let mut info = RngInfo::empty();
    let irc = rng_info(&mut info);
    print("[rng] info rc=");
    print_i64(irc);
    print(" seeded=");
    print_u64(info.seeded as u64);
    print(" hw_sources=");
    print_u64(info.hw_sources as u64);
    print(" bytes=");
    print_u64(info.bytes_generated);
    print(" reseeds=");
    print_u64(info.reseed_count);
    print(" health_fail=");
    print_u64(info.health_failures);
    print("\n");
    let mut s1 = [0u8; 16];
    let mut s2 = [0u8; 16];
    let r1 = getrandom(&mut s1);
    let r2 = getrandom(&mut s2);
    if r1 == 16 && r2 == 16 {
        let nonzero = s1 != [0u8; 16] && s2 != [0u8; 16];
        let distinct = s1 != s2;
        print("[rng] ok s1=");
        print_hex_bytes(&s1);
        print(" s2=");
        print_hex_bytes(&s2);
        print(" distinct=");
        print_u64(if nonzero && distinct { 1 } else { 0 });
        print("\n");
    } else {
        print("[rng] fail_closed rc=");
        print_i64(if r1 < 0 { r1 } else { r2 });
        print("\n");
    }
}

fn cmd_log(log_ep: Option<u32>, arg: &[u8]) {
    let Some(ep) = log_ep else {
        print("log: veltrix.log service not online\n");
        return;
    };
    let (sub, rest) = split_first(arg);
    match sub {
        b"" | b"dump" => {
            let shm = shm_create(4096);
            if shm <= 0 {
                return;
            }
            let mut req = IpcMsg::empty();
            req.tag = LOG_OP_DUMP_SHM;
            req.cap = shm as u32;
            let mut rep = IpcMsg::empty();
            if ipc_call(ep, &req, &mut rep) == E_OK && rep.tag == 0 && rep.len >= 4 {
                let n = u32::from_le_bytes([rep.data[0], rep.data[1], rep.data[2], rep.data[3]]) as usize;
                let va = shm_map(shm as u32, 0, SHM_MAP_READ);
                if va > 0 {
                    let s = unsafe { core::slice::from_raw_parts(va as usize as *const u8, n.min(4096)) };
                    print_bytes(s);
                    let _ = shm_unmap(va as usize);
                }
            }
            let _ = cap_close(shm as u32);
        }
        b"stats" => {
            let req = IpcMsg::from_bytes(LOG_OP_STATS, b"");
            let mut rep = IpcMsg::empty();
            if ipc_call(ep, &req, &mut rep) == E_OK && rep.tag == 0 {
                print("[log] ");
                print_bytes(rep.as_bytes());
                print("\n");
            }
        }
        b"write" => {
            if let Ok(s) = core::str::from_utf8(rest) {
                if !s.is_empty() && syslog(ep, LOG_LEVEL_INFO, s) == E_OK {
                    print("[log] recorded\n");
                }
            }
        }
        b"persist" => {
            let req = IpcMsg::from_bytes(LOG_OP_PERSIST, b"");
            let mut rep = IpcMsg::empty();
            if ipc_call(ep, &req, &mut rep) == E_OK && rep.tag == 0 {
                let n = u32::from_le_bytes([rep.data[0], rep.data[1], rep.data[2], rep.data[3]]);
                print("[log] persisted ");
                print_u64(n as u64);
                print(" bytes -> /data/var/syslog.log\n");
            } else {
                print("[log] persist failed\n");
            }
        }
        _ => print("usage: log dump | stats | write <msg> | persist\n"),
    }
}

// ---- V-Mail interactive commands (LOCAL_SEALED + TREATY_HPKE) ----

static mut SESSION_BOX: [u8; VMAIL_MAX_ID_LEN] = [0; VMAIL_MAX_ID_LEN];
static mut SESSION_LEN: usize = 0;
static mut ENV_BUF: [u8; VMAIL_MAX_ENVELOPE_LEN] = [0; VMAIL_MAX_ENVELOPE_LEN];
static mut SUBJ_BUF: [u8; VMAIL_MAX_SUBJECT_LEN] = [0; VMAIL_MAX_SUBJECT_LEN];
static mut BODY_BUF: [u8; VMAIL_MAX_BODY_LEN] = [0; VMAIL_MAX_BODY_LEN];
static mut HPKE_SK: [u8; 32] = [0; 32];
static mut HPKE_PK: [u8; 32] = [0; 32];
static mut HPKE_READY: bool = false;
const MAX_PEER_KEYS: usize = 8;
static mut PEER_NAME: [[u8; VMAIL_MAX_ID_LEN]; MAX_PEER_KEYS] = [[0; VMAIL_MAX_ID_LEN]; MAX_PEER_KEYS];
static mut PEER_NLEN: [usize; MAX_PEER_KEYS] = [0; MAX_PEER_KEYS];
static mut PEER_PK: [[u8; 32]; MAX_PEER_KEYS] = [[0; 32]; MAX_PEER_KEYS];

fn session_name() -> Option<&'static [u8]> {
    unsafe {
        let n = SESSION_LEN;
        if n == 0 {
            None
        } else {
            let b: &'static [u8; VMAIL_MAX_ID_LEN] = &*addr_of_mut!(SESSION_BOX);
            Some(&b[..n])
        }
    }
}

fn set_session(name: &[u8]) {
    unsafe {
        let b = &mut *addr_of_mut!(SESSION_BOX);
        *b = [0; VMAIL_MAX_ID_LEN];
        b[..name.len()].copy_from_slice(name);
        SESSION_LEN = name.len();
        // Keys are per mailbox session; wipe on identity change.
        *addr_of_mut!(HPKE_SK) = [0; 32];
        *addr_of_mut!(HPKE_PK) = [0; 32];
        HPKE_READY = false;
    }
}

fn clear_session() {
    unsafe {
        *addr_of_mut!(SESSION_BOX) = [0; VMAIL_MAX_ID_LEN];
        SESSION_LEN = 0;
        *addr_of_mut!(HPKE_SK) = [0; 32];
        *addr_of_mut!(HPKE_PK) = [0; 32];
        HPKE_READY = false;
    }
}

fn try_restore_hpke_sk(ep: u32, password: &[u8], mailbox: &[u8]) {
    match vmail_get_sk_wrap(ep) {
        Ok(wrap) => match unwrap_hpke_secret(password, mailbox, &wrap) {
            Ok(sk_raw) => {
                let sk = HpkeSecretKey(sk_raw);
                let pk = NativeHpkeEndpoint::public_from_secret(&sk);
                unsafe {
                    *addr_of_mut!(HPKE_SK) = sk_raw;
                    *addr_of_mut!(HPKE_PK) = pk.0;
                    HPKE_READY = true;
                }
                print("vmail: HPKE sk restored from wrapped store\n");
            }
            Err(_) => {
                print("vmail: wrapped sk present but unwrap failed (wrong password?)\n");
            }
        },
        Err(e) if e == E_NOTFOUND => {}
        Err(e) => print_err("sk-wrap load", e),
    }
}

fn persist_hpke_sk_wrap(ep: u32, password: &[u8], mailbox: &[u8], sk: &[u8; 32]) -> bool {
    let mut nonce = [0u8; 16];
    if vos_hpke_rng(&mut nonce).is_err() {
        print("vmail: ERR no entropy for sk wrap\n");
        return false;
    }
    let wrap = wrap_hpke_secret(password, mailbox, sk, &nonce);
    let rc = vmail_set_sk_wrap(ep, &wrap);
    if rc == E_OK {
        print("vmail: HPKE sk wrapped for login restore\n");
        true
    } else {
        print_err("sk-wrap save", rc);
        false
    }
}

fn prompt_wrap_password(out: &mut [u8]) -> Option<usize> {
    let mut over = false;
    print("wrap password: ");
    let n = read_line(out, false, &mut over);
    if over || n == 0 {
        None
    } else {
        Some(n)
    }
}

fn vos_hpke_rng(out: &mut [u8]) -> Result<(), SdkError> {
    let mut off = 0usize;
    while off < out.len() {
        let take = (out.len() - off).min(256);
        let rc = getrandom(&mut out[off..off + take]);
        if rc != take as i64 {
            return Err(SdkError::EntropyUnavailable);
        }
        off += take;
    }
    Ok(())
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_hex32(s: &[u8]) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = hex_nibble(s[i * 2])?;
        let lo = hex_nibble(s[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn print_hex32(b: &[u8; 32]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = [0u8; 64];
    for i in 0..32 {
        out[i * 2] = HEX[(b[i] >> 4) as usize];
        out[i * 2 + 1] = HEX[(b[i] & 0xf) as usize];
    }
    print_bytes(&out);
}

fn peer_store(name: &[u8], pk: &[u8; 32]) -> bool {
    unsafe {
        for i in 0..MAX_PEER_KEYS {
            if PEER_NLEN[i] == name.len() && &PEER_NAME[i][..name.len()] == name {
                PEER_PK[i] = *pk;
                return true;
            }
        }
        for i in 0..MAX_PEER_KEYS {
            if PEER_NLEN[i] == 0 {
                PEER_NAME[i] = [0; VMAIL_MAX_ID_LEN];
                PEER_NAME[i][..name.len()].copy_from_slice(name);
                PEER_NLEN[i] = name.len();
                PEER_PK[i] = *pk;
                return true;
            }
        }
    }
    false
}

fn peer_lookup(name: &[u8]) -> Option<[u8; 32]> {
    unsafe {
        for i in 0..MAX_PEER_KEYS {
            if PEER_NLEN[i] == name.len() && &PEER_NAME[i][..name.len()] == name {
                return Some(PEER_PK[i]);
            }
        }
    }
    None
}

fn resolve_recipient_pk(ep: u32, name: &[u8]) -> Option<[u8; 32]> {
    if let Some(pk) = peer_lookup(name) {
        return Some(pk);
    }
    let s = core::str::from_utf8(name).ok()?;
    vmail_get_hpke_pk(ep, s).ok()
}

fn parse_u32(s: &[u8]) -> Option<u32> {
    if s.is_empty() || s.len() > 10 {
        return None;
    }
    let mut v: u64 = 0;
    for &c in s {
        if c < b'0' || c > b'9' {
            return None;
        }
        v = v * 10 + (c - b'0') as u64;
    }
    if v > u32::MAX as u64 {
        None
    } else {
        Some(v as u32)
    }
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > hay.len() {
        return false;
    }
    for i in 0..=(hay.len() - needle.len()) {
        if &hay[i..i + needle.len()] == needle {
            return true;
        }
    }
    false
}

/// Resolve `<id>` or the keyword `last` (highest message id in the logged-in inbox).
fn resolve_id(ep: u32, arg: &[u8]) -> Option<u32> {
    let (tok, _) = split_first(arg);
    if tok == b"last" {
        let mut idx = 0u32;
        let mut best: Option<u32> = None;
        while let Ok((mid, _ts, _clen, _mode, _s)) = vmail_list(ep, idx) {
            best = Some(best.map_or(mid, |b| b.max(mid)));
            idx += 1;
        }
        if best.is_none() {
            print("vmail: (no messages)\n");
        }
        return best;
    }
    let v = parse_u32(tok);
    if v.is_none() {
        print("vmail: expected a message id or 'last'\n");
    }
    v
}

fn print_err(what: &str, e: i64) {
    print("vmail: ");
    print(what);
    print(" failed: ");
    match e {
        E_PERM => print("permission denied / not logged in"),
        E_NOTFOUND => print("not found"),
        E_EXISTS => print("already exists"),
        E_NOSPC => print("no space (table full)"),
        E_INVAL => print("invalid argument"),
        E_NOSYS => print("not implemented"),
        _ => {
            print("err=");
            print_i64(e);
        }
    }
    print("\n");
}

/// Read a hidden secret into `buf`; returns length, or None on policy violation.
fn prompt_secret(label: &str, buf: &mut [u8; MAX_SECRET_LEN], confirm: bool) -> Option<usize> {
    let mut over = false;
    print(label);
    let n = read_line(&mut buf[..], false, &mut over);
    if over || n < MIN_SECRET_LEN {
        print("vmail: secret must be 8-96 printable characters\n");
        return None;
    }
    if confirm {
        let mut again = [0u8; MAX_SECRET_LEN];
        print("confirm: ");
        let m = read_line(&mut again[..], false, &mut over);
        let same = m == n && !over && &again[..m] == &buf[..n];
        wipe(&mut again);
        if !same {
            print("vmail: secrets do not match\n");
            return None;
        }
    }
    Some(n)
}

fn vmail_cmd_register(ep: u32, arg: &[u8]) {
    let (boxname, _) = split_first(arg);
    if !valid_mailbox_id(boxname) {
        print("usage: vmail register <mailbox>   (1-24 chars: a-z 0-9 . _ -)\n");
        return;
    }
    let mut pw = [0u8; MAX_SECRET_LEN];
    let Some(n) = prompt_secret("new password: ", &mut pw, true) else {
        wipe(&mut pw);
        return;
    };
    let mut secret = derive_account_secret(&pw[..n], boxname, VMAIL_KDF_ROUNDS);
    wipe(&mut pw);
    let verifier = derive_auth_verifier(&secret);
    wipe(&mut secret);
    let name = core::str::from_utf8(boxname).unwrap_or("");
    let rc = vmail_register_box(ep, name, &verifier);
    if rc == E_OK {
        print("vmail: mailbox registered: ");
        print(name);
        print(" (use 'vmail login ");
        print(name);
        print("')\n");
    } else {
        print_err("register", rc);
    }
}

fn vmail_cmd_login(ep: u32, arg: &[u8]) {
    let (boxname, _) = split_first(arg);
    if !valid_mailbox_id(boxname) {
        print("usage: vmail login <mailbox>\n");
        return;
    }
    let mut pw = [0u8; MAX_SECRET_LEN];
    let mut over = false;
    print("password: ");
    let n = read_line(&mut pw[..], false, &mut over);
    if over || n == 0 {
        wipe(&mut pw);
        print("vmail: login failed\n");
        return;
    }
    let mut secret = derive_account_secret(&pw[..n], boxname, VMAIL_KDF_ROUNDS);
    let name = core::str::from_utf8(boxname).unwrap_or("");
    let rc = vmail_auth_box(ep, name, &secret);
    wipe(&mut secret);
    if rc == E_OK {
        set_session(boxname);
        print("vmail: logged in as ");
        print(name);
        print("\n");
        try_restore_hpke_sk(ep, &pw[..n], boxname);
        wipe(&mut pw);
    } else {
        wipe(&mut pw);
        clear_session();
        print("vmail: login failed (bad mailbox or password)\n");
    }
}

fn vmail_cmd_logout(ep: u32) {
    let rc = vmail_logout(ep);
    clear_session();
    if rc == E_OK {
        print("vmail: logged out\n");
    } else {
        print_err("logout", rc);
    }
}

fn vmail_cmd_keygen(ep: u32) {
    let Some(boxname) = session_name() else {
        print("vmail: login first\n");
        return;
    };
    match NativeHpkeEndpoint::generate_keypair(vos_hpke_rng) {
        Ok((sk, pk)) => {
            unsafe {
                *addr_of_mut!(HPKE_SK) = sk.0;
                *addr_of_mut!(HPKE_PK) = pk.0;
                HPKE_READY = true;
            }
            let rc = vmail_set_hpke_pk(ep, &pk.0);
            if rc == E_OK {
                print("vmail: HPKE keypair ready; pubkey=");
                print_hex32(&pk.0);
                print(" (published)\n");
                let mut pw = [0u8; MAX_SECRET_LEN];
                if let Some(n) = prompt_wrap_password(&mut pw) {
                    let _ = persist_hpke_sk_wrap(ep, &pw[..n], boxname, &sk.0);
                    wipe(&mut pw);
                } else {
                    wipe(&mut pw);
                    print("vmail: sk wrap skipped (re-login will not restore sk)\n");
                }
            } else {
                print_err("keygen publish", rc);
            }
        }
        Err(SdkError::EntropyUnavailable) => {
            print("vmail: ERR no trusted entropy (CSPRNG offline)\n");
        }
        Err(_) => print("vmail: keygen failed\n"),
    }
}

fn vmail_cmd_pubkey(ep: u32, arg: &[u8]) {
    let (who, _) = split_first(arg);
    if who.is_empty() {
        unsafe {
            if !HPKE_READY {
                print("vmail: no local HPKE key (run 'vmail keygen')\n");
                return;
            }
            print("vmail: pubkey=");
            print_hex32(&*addr_of_mut!(HPKE_PK));
            print("\n");
        }
        return;
    }
    if !valid_mailbox_id(who) {
        print("usage: vmail pubkey [mailbox]\n");
        return;
    }
    let name = core::str::from_utf8(who).unwrap_or("");
    match vmail_get_hpke_pk(ep, name) {
        Ok(pk) => {
            print("vmail: ");
            print(name);
            print(" pubkey=");
            print_hex32(&pk);
            print("\n");
        }
        Err(e) => print_err("pubkey", e),
    }
}

fn vmail_cmd_export_sk() {
    unsafe {
        if !HPKE_READY {
            print("vmail: no local HPKE key\n");
            return;
        }
        print("vmail: sk=");
        print_hex32(&*addr_of_mut!(HPKE_SK));
        print(" (lab export only; wipe after transfer)\n");
    }
}

fn vmail_cmd_import_sk(ep: u32, arg: &[u8]) {
    let Some(boxname) = session_name() else {
        print("vmail: login first\n");
        return;
    };
    let (hex, _) = split_first(arg);
    let Some(sk_raw) = parse_hex32(hex) else {
        print("usage: vmail import-sk <64-hex-sk>\n");
        return;
    };
    let sk = HpkeSecretKey(sk_raw);
    let pk = NativeHpkeEndpoint::public_from_secret(&sk);
    unsafe {
        *addr_of_mut!(HPKE_SK) = sk_raw;
        *addr_of_mut!(HPKE_PK) = pk.0;
        HPKE_READY = true;
    }
    let rc = vmail_set_hpke_pk(ep, &pk.0);
    if rc == E_OK {
        print("vmail: imported HPKE sk; pubkey=");
        print_hex32(&pk.0);
        print("\n");
        let mut pw = [0u8; MAX_SECRET_LEN];
        if let Some(n) = prompt_wrap_password(&mut pw) {
            let _ = persist_hpke_sk_wrap(ep, &pw[..n], boxname, &sk_raw);
            wipe(&mut pw);
        } else {
            wipe(&mut pw);
            print("vmail: sk wrap skipped\n");
        }
    } else {
        print_err("import-sk publish", rc);
    }
}

fn vmail_cmd_peer_key(arg: &[u8]) {
    let (name, rest) = split_first(arg);
    let (hex, _) = split_first(rest);
    if !valid_mailbox_id(name) {
        print("usage: vmail peer-key <mailbox> <64-hex-pk>\n");
        return;
    }
    let Some(pk) = parse_hex32(hex) else {
        print("usage: vmail peer-key <mailbox> <64-hex-pk>\n");
        return;
    };
    if !peer_store(name, &pk) {
        print("vmail: peer-key table full (max 8)\n");
        return;
    }
    print("vmail: trusted peer ");
    print_bytes(name);
    print(" pk=");
    print_hex32(&pk);
    print("\n");
}

fn read_body_into(body: &mut [u8]) -> Option<usize> {
    print("body (end with a line containing only '.', max 2048 bytes):\n");
    let mut blen = 0usize;
    let mut too_long = false;
    loop {
        let mut line = [0u8; MAX_LINE];
        let mut over = false;
        let n = read_line(&mut line[..], true, &mut over);
        if n == 1 && line[0] == b'.' {
            break;
        }
        if over || blen + n + 1 > VMAIL_MAX_BODY_LEN {
            too_long = true;
            continue;
        }
        body[blen..blen + n].copy_from_slice(&line[..n]);
        blen += n;
        body[blen] = b'\n';
        blen += 1;
    }
    if too_long {
        wipe(body);
        print("vmail: body too long or line too long; nothing sent\n");
        None
    } else {
        Some(blen)
    }
}

fn vmail_cmd_send_hpke(ep: u32, arg: &[u8], tls: bool) {
    let Some(me) = session_name() else {
        print("vmail: login first\n");
        return;
    };
    unsafe {
        if !HPKE_READY {
            print("vmail: run 'vmail keygen' first (sender identity key optional; recipient pk required)\n");
            // Sender sk not required for Base HPKE seal; only recipient pk. Continue.
        }
    }
    let (to, rest) = split_first(arg);
    if !valid_mailbox_id(to) {
        if tls {
            print("usage: vmail send-hpke-tls <to> <ip>[:port] <sni> <subject>\n");
        } else {
            print("usage: vmail send-hpke <to> <subject>\n");
        }
        return;
    }
    let (peer_ip, peer_port, sni_str, subject) = if tls {
        let (ipport, rest2) = split_first(rest);
        let (sni, subject) = split_first(rest2);
        let Some((ip_s, port)) = parse_ip_opt_port(ipport, VMAIL_PEER_DEFAULT_PORT) else {
            print("usage: vmail send-hpke-tls <to> <ip>[:port] <sni> <subject>\n");
            return;
        };
        if sni.is_empty()
            || !valid_sni(sni)
            || subject.is_empty()
            || subject.len() > VMAIL_MAX_SUBJECT_LEN
        {
            print("usage: vmail send-hpke-tls <to> <ip>[:port] <sni> <subject>\n");
            return;
        }
        let sni_str = core::str::from_utf8(sni).unwrap_or("");
        (ip_s, port, sni_str, subject)
    } else {
        let (subject, _) = split_first(rest);
        if subject.is_empty() || subject.len() > VMAIL_MAX_SUBJECT_LEN {
            print("usage: vmail send-hpke <to> <subject>\n");
            return;
        }
        ([0u8; 4], 0u16, "", subject)
    };

    let Some(pk_raw) = resolve_recipient_pk(ep, to) else {
        print("vmail: recipient HPKE pubkey unknown (use 'vmail peer-key' or publish on same host)\n");
        return;
    };
    let body = unsafe { &mut *addr_of_mut!(BODY_BUF) };
    let Some(blen) = read_body_into(body) else {
        return;
    };
    let flags = if tls {
        VMAIL_FLAG_SEALED | VMAIL_FLAG_TLS_PEER
    } else {
        VMAIL_FLAG_SEALED | VMAIL_FLAG_OFFLINE_LOCAL
    };
    let env = unsafe { &mut *addr_of_mut!(ENV_BUF) };
    let recip_pk = HpkePublicKey32(pk_raw);
    let res = NativeHpkeEndpoint::seal_vmail_envelope(
        vos_hpke_rng,
        &recip_pk,
        me,
        to,
        subject,
        &body[..blen],
        flags,
        &mut env[..],
    );
    wipe(&mut body[..]);
    let total = match res {
        Ok(t) => t,
        Err(SdkError::EntropyUnavailable) => {
            print("vmail: ERR no trusted entropy (CSPRNG offline)\n");
            return;
        }
        Err(_) => {
            print("vmail: HPKE seal failed\n");
            return;
        }
    };
    if tls {
        let rc = vmail_peer_send_envelope(ep, peer_ip, peer_port, sni_str, &env[..total]);
        wipe(&mut env[..total]);
        match rc {
            Ok(jid) => {
                print("vmail: queued job=");
                print_u64(jid as u64);
                print(" (TLS_PEER+TREATY_HPKE 1:1; not MLS)\n");
            }
            Err(e) => print_err("send-hpke-tls", e),
        }
    } else {
        let rc = vmail_send_envelope(ep, &env[..total]);
        wipe(&mut env[..total]);
        match rc {
            Ok(mid) => {
                print("vmail: sent id=");
                print_u64(mid as u64);
                print(" (TREATY_HPKE 1:1, same-machine; not MLS)\n");
            }
            Err(e) => print_err("send-hpke", e),
        }
    }
}

fn vmail_cmd_send(ep: u32, arg: &[u8]) {
    let Some(me) = session_name() else {
        print("vmail: login first ('vmail login <mailbox>')\n");
        return;
    };
    let (to, subject) = split_first(arg);
    if !valid_mailbox_id(to) || subject.is_empty() || subject.len() > VMAIL_MAX_SUBJECT_LEN {
        print("usage: vmail send <to> <subject (1-64 chars)>\n");
        return;
    }
    let body = unsafe { &mut *addr_of_mut!(BODY_BUF) };
    print("body (end with a line containing only '.', max 2048 bytes):\n");
    let mut blen = 0usize;
    let mut too_long = false;
    loop {
        let mut line = [0u8; MAX_LINE];
        let mut over = false;
        let n = read_line(&mut line[..], true, &mut over);
        if n == 1 && line[0] == b'.' {
            break;
        }
        if over || blen + n + 1 > VMAIL_MAX_BODY_LEN {
            too_long = true;
            continue;
        }
        body[blen..blen + n].copy_from_slice(&line[..n]);
        blen += n;
        body[blen] = b'\n';
        blen += 1;
    }
    if too_long {
        wipe(&mut body[..]);
        print("vmail: body too long or line over 128 chars; nothing sent\n");
        return;
    }
    let mut pass = [0u8; MAX_SECRET_LEN];
    let Some(pn) = prompt_secret("shared passphrase (told to recipient out-of-band): ", &mut pass, true) else {
        wipe(&mut pass);
        wipe(&mut body[..]);
        return;
    };
    let mut key = derive_seal_key(&pass[..pn], me, to, VMAIL_KDF_ROUNDS);
    wipe(&mut pass);
    let mut nonce = [0u8; 16];
    if getrandom(&mut nonce) != 16 {
        wipe(&mut key);
        wipe(&mut body[..]);
        print("vmail: ERR no trusted entropy (CSPRNG offline)\n");
        return;
    }
    let env = unsafe { &mut *addr_of_mut!(ENV_BUF) };
    let res = seal_local_envelope(&key, &nonce, me, to, subject, &body[..blen], &mut env[..]);
    wipe(&mut nonce);
    wipe(&mut key);
    wipe(&mut body[..]);
    let total = match res {
        Ok(t) => t,
        Err(e) => {
            print_err("seal", e);
            return;
        }
    };
    let rc = vmail_send_envelope(ep, &env[..total]);
    wipe(&mut env[..total]);
    match rc {
        Ok(id) => {
            print("vmail: sent id=");
            print_u64(id as u64);
            print(" to ");
            print_bytes(to);
            print(" (LOCAL_SEALED, same-machine delivery only; not sent over any network)\n");
        }
        Err(e) => print_err("send", e),
    }
}

fn parse_ip_opt_port(s: &[u8], default_port: u16) -> Option<([u8; 4], u16)> {
    if let Some(pos) = s.iter().position(|&b| b == b':') {
        let ip = parse_ipv4(&s[..pos])?;
        let port = parse_u16(&s[pos + 1..])?;
        if port == 0 {
            return None;
        }
        Some((ip, port))
    } else {
        Some((parse_ipv4(s)?, default_port))
    }
}

fn print_ip4(ip: [u8; 4]) {
    print_u64(ip[0] as u64);
    print(".");
    print_u64(ip[1] as u64);
    print(".");
    print_u64(ip[2] as u64);
    print(".");
    print_u64(ip[3] as u64);
}

fn vmail_cmd_send_tls(ep: u32, arg: &[u8]) {
    let Some(me) = session_name() else {
        print("vmail: login first ('vmail login <mailbox>')\n");
        return;
    };
    let (to, rest1) = split_first(arg);
    let (host, rest2) = split_first(rest1);
    let (sni, subject) = split_first(rest2);
    let Some((peer_ip, peer_port)) = parse_ip_opt_port(host, VMAIL_PEER_DEFAULT_PORT) else {
        print("usage: vmail send-tls <to> <ip>[:port] <sni> <subject (1-64 chars)>\n");
        return;
    };
    if !valid_mailbox_id(to)
        || !valid_sni(sni)
        || subject.is_empty()
        || subject.len() > VMAIL_MAX_SUBJECT_LEN
    {
        print("usage: vmail send-tls <to> <ip>[:port] <sni> <subject (1-64 chars)>\n");
        return;
    }
    let body = unsafe { &mut *addr_of_mut!(BODY_BUF) };
    print("body (end with a line containing only '.', max 2048 bytes):\n");
    let mut blen = 0usize;
    let mut too_long = false;
    loop {
        let mut line = [0u8; MAX_LINE];
        let mut over = false;
        let n = read_line(&mut line[..], true, &mut over);
        if n == 1 && line[0] == b'.' {
            break;
        }
        if over || blen + n + 1 > VMAIL_MAX_BODY_LEN {
            too_long = true;
            continue;
        }
        body[blen..blen + n].copy_from_slice(&line[..n]);
        blen += n;
        body[blen] = b'\n';
        blen += 1;
    }
    if too_long {
        wipe(&mut body[..]);
        print("vmail: body too long or line over 128 chars; nothing sent\n");
        return;
    }
    let mut pass = [0u8; MAX_SECRET_LEN];
    let Some(pn) = prompt_secret("shared passphrase (told to recipient out-of-band): ", &mut pass, true) else {
        wipe(&mut pass);
        wipe(&mut body[..]);
        return;
    };
    let mut key = derive_seal_key(&pass[..pn], me, to, VMAIL_KDF_ROUNDS);
    wipe(&mut pass);
    let mut nonce = [0u8; 16];
    if getrandom(&mut nonce) != 16 {
        wipe(&mut key);
        wipe(&mut body[..]);
        print("vmail: ERR no trusted entropy (CSPRNG offline)\n");
        return;
    }
    let env = unsafe { &mut *addr_of_mut!(ENV_BUF) };
    let res = seal_local_envelope_with_flags(
        &key,
        &nonce,
        me,
        to,
        subject,
        &body[..blen],
        VMAIL_FLAG_SEALED | VMAIL_FLAG_TLS_PEER,
        &mut env[..],
    );
    wipe(&mut nonce);
    wipe(&mut key);
    wipe(&mut body[..]);
    let total = match res {
        Ok(t) => t,
        Err(e) => {
            print_err("seal", e);
            return;
        }
    };
    let sni_str = core::str::from_utf8(sni).unwrap_or("");
    let rc = vmail_peer_send_envelope(ep, peer_ip, peer_port, sni_str, &env[..total]);
    wipe(&mut env[..total]);
    match rc {
        Ok(job_id) => {
            print("vmail: queued job=");
            print_u64(job_id as u64);
            print(" to ");
            print_bytes(to);
            print("@");
            print_ip4(peer_ip);
            print(":");
            print_u64(peer_port as u64);
            print(" sni=");
            print_bytes(sni);
            print(" (TLS_PEER+LOCAL_SEALED; not HPKE/MLS)\n");
        }
        Err(e) => print_err("send-tls", e),
    }
}

fn vmail_cmd_outbox(ep: u32) {
    match vmail_peer_outbox_stat(ep) {
        Ok(st) => {
            print("vmail: outbox pending=");
            print_u64(st.pending as u64);
            print(" delivered=");
            print_u64(st.delivered as u64);
            print(" failed_perm=");
            print_u64(st.failed_perm as u64);
            print(" tls_online=");
            print_u64(st.tls_online as u64);
            print(" tls_rejects=");
            print_u64(st.tls_rejects as u64);
            print(" tx_bytes=");
            print_u64(st.tx_bytes as u64);
            print(" rx_bytes=");
            print_u64(st.rx_bytes as u64);
            print("\n");
        }
        Err(e) => {
            print_err("outbox", e);
            return;
        }
    }
    if session_name().is_some() {
        let mut idx = 0u32;
        while let Ok((jid, att, ip, port, slen, sni)) = vmail_peer_outbox_list(ep, idx) {
            print("  job=");
            print_u64(jid as u64);
            print(" attempts=");
            print_u64(att as u64);
            print(" dst=");
            print_ip4(ip);
            print(":");
            print_u64(port as u64);
            print(" sni=");
            print_bytes(&sni[..slen]);
            print("\n");
            idx += 1;
        }
    }
    let net_cap = svc_lookup("veltrix.vmail.net");
    if net_cap > 0 {
        if let Ok(nst) = vmail_net_daemon_status(net_cap as u32) {
            print("vmail-net: tls13=");
            print_u64(nst.tls_ready as u64);
            print(" port=");
            print_u64(nst.listen_port as u64);
            print(" tx_ok=");
            print_u64(nst.tx_ok as u64);
            print(" rx_ok=");
            print_u64(nst.rx_ok as u64);
            print(" tls_rejects=");
            print_u64(nst.tls_rejects as u64);
            print(" heap_live=");
            print_u64(nst.heap_live as u64);
            print(" heap_peak=");
            print_u64(nst.heap_peak as u64);
            print("\n");
        }
        let _ = cap_close(net_cap as u32);
    }
}

fn vmail_sec_label(mode: u32, flags: u32) -> &'static str {
    if mode == VMAIL_MODE_TREATY_HPKE_MLS {
        "HPKE E2EE"
    } else if mode == VMAIL_MODE_SMTP_TRANSPORT {
        "SMTP(E_NOSYS)"
    } else if (flags & VMAIL_FLAG_TLS_PEER) != 0 {
        "TLS"
    } else {
        "LOCAL"
    }
}

fn vmail_cmd_list(ep: u32, only_from: Option<&[u8]>) {
    let mut idx = 0u32;
    let mut shown = 0u32;
    loop {
        match vmail_list_ex(ep, idx) {
            Ok((mid, ts, clen, mode, flags, sender)) => {
                idx += 1;
                let sid = id_slice(&sender);
                if let Some(f) = only_from {
                    if sid != f {
                        continue;
                    }
                }
                if shown == 0 {
                    print("ID     SECURITY    FROM                      T_MS        SEALED_BYTES\n");
                }
                print_u64(mid as u64);
                print("      ");
                let sl = vmail_sec_label(mode, flags);
                print(sl);
                for _ in sl.len()..12 {
                    print(" ");
                }
                print_bytes(sid);
                print("   ");
                print_u64(ts);
                print("   ");
                print_u64(clen as u64);
                print("\n");
                shown += 1;
            }
            Err(E_NOTFOUND) => break,
            Err(e) => {
                print_err("list", e);
                return;
            }
        }
    }
    if shown == 0 {
        print("(no messages)\n");
    }
}

/// Fetch envelope `id` into ENV_BUF and parse its plaintext header.
fn fetch_header(ep: u32, id: u32) -> Result<(usize, VmailEnvelopeHeader), i64> {
    let env = unsafe { &mut *addr_of_mut!(ENV_BUF) };
    let got = vmail_read_envelope(ep, id, &mut env[..])?;
    if got < VmailEnvelopeHeader::SIZE {
        return Err(E_IO);
    }
    let mut hdr = VmailEnvelopeHeader::empty();
    unsafe {
        core::ptr::copy_nonoverlapping(
            env.as_ptr(),
            (&mut hdr as *mut VmailEnvelopeHeader) as *mut u8,
            VmailEnvelopeHeader::SIZE,
        );
    }
    Ok((got, hdr))
}

fn vmail_print_opened(h: &VmailEnvelopeHeader, subj: &[u8], body: &[u8]) {
    print("Security: ");
    print(vmail_sec_label(h.security_mode, h.flags));
    print("\nFrom: ");
    print_bytes(id_slice(&h.sender));
    print("\nTo: ");
    print_bytes(id_slice(&h.recipient));
    print("\nSubject: ");
    print_safe(subj);
    print("\n\n");
    print_safe(body);
    if body.is_empty() || body[body.len() - 1] != b'\n' {
        print("\n");
    }
}

fn vmail_cmd_read(ep: u32, arg: &[u8]) {
    let Some(id) = resolve_id(ep, arg) else {
        return;
    };
    let (got, hdr) = match fetch_header(ep, id) {
        Ok(v) => v,
        Err(e) => {
            print_err("read", e);
            return;
        }
    };
    let env = unsafe { &mut *addr_of_mut!(ENV_BUF) };
    let subj = unsafe { &mut *addr_of_mut!(SUBJ_BUF) };
    let body = unsafe { &mut *addr_of_mut!(BODY_BUF) };

    if hdr.security_mode == VMAIL_MODE_TREATY_HPKE_MLS {
        let ready = unsafe { HPKE_READY };
        if !ready {
            wipe(&mut env[..got]);
            print("vmail: TREATY_HPKE message needs local sk (keygen or import-sk)\n");
            return;
        }
        let sk = HpkeSecretKey(unsafe { *addr_of_mut!(HPKE_SK) });
        let res = NativeHpkeEndpoint::open_vmail_envelope(&sk, &env[..got], &mut subj[..], &mut body[..]);
        wipe(&mut env[..got]);
        match res {
            Ok((h, sl, bl)) => vmail_print_opened(&h, &subj[..sl], &body[..bl]),
            Err(_) => print("vmail: cannot open: wrong HPKE key or message was tampered with\n"),
        }
        wipe(&mut subj[..]);
        wipe(&mut body[..]);
        return;
    }

    let mut pass = [0u8; MAX_SECRET_LEN];
    let mut over = false;
    print("shared passphrase: ");
    let pn = read_line(&mut pass[..], false, &mut over);
    if over || pn == 0 {
        wipe(&mut pass);
        wipe(&mut env[..got]);
        print("vmail: no passphrase given\n");
        return;
    }
    let mut key = derive_seal_key(&pass[..pn], id_slice(&hdr.sender), id_slice(&hdr.recipient), VMAIL_KDF_ROUNDS);
    wipe(&mut pass);
    let res = open_local_envelope(&key, &env[..got], &mut subj[..], &mut body[..]);
    wipe(&mut env[..got]);
    wipe(&mut key);
    match res {
        Ok((h, sl, bl)) => vmail_print_opened(&h, &subj[..sl], &body[..bl]),
        Err(_) => print("vmail: cannot open: wrong passphrase or message was tampered with\n"),
    }
    wipe(&mut subj[..]);
    wipe(&mut body[..]);
}

fn vmail_cmd_rm(ep: u32, arg: &[u8]) {
    let Some(id) = resolve_id(ep, arg) else {
        return;
    };
    let rc = vmail_delete(ep, id);
    if rc == E_OK {
        print("vmail: deleted id=");
        print_u64(id as u64);
        print("\n");
    } else {
        print_err("delete", rc);
    }
}

fn vmail_cmd_search(ep: u32, arg: &[u8]) {
    let q = trim_ascii(arg);
    if q.is_empty() || q.len() > VMAIL_MAX_SUBJECT_LEN {
        print("usage: vmail search from:<mailbox> | vmail search <text>\n");
        return;
    }
    if q.len() > 5 && &q[..5] == b"from:" {
        vmail_cmd_list(ep, Some(&q[5..]));
        return;
    }
    let mut pass = [0u8; MAX_SECRET_LEN];
    let mut over = false;
    print("shared passphrase (text search decrypts each message locally): ");
    let pn = read_line(&mut pass[..], false, &mut over);
    if over || pn == 0 {
        wipe(&mut pass);
        print("vmail: no passphrase given\n");
        return;
    }
    let mut idx = 0u32;
    let mut hits = 0u32;
    let mut unreadable = 0u32;
    print("ID     FROM        SUBJECT\n");
    loop {
        let (mid, sender) = match vmail_list(ep, idx) {
            Ok((mid, _ts, _clen, _mode, sender)) => (mid, sender),
            Err(E_NOTFOUND) => break,
            Err(e) => {
                wipe(&mut pass);
                print_err("search", e);
                return;
            }
        };
        idx += 1;
        let Ok((got, hdr)) = fetch_header(ep, mid) else {
            unreadable += 1;
            continue;
        };
        let mut key = derive_seal_key(&pass[..pn], id_slice(&hdr.sender), id_slice(&hdr.recipient), VMAIL_KDF_ROUNDS);
        let env = unsafe { &mut *addr_of_mut!(ENV_BUF) };
        let subj = unsafe { &mut *addr_of_mut!(SUBJ_BUF) };
        let body = unsafe { &mut *addr_of_mut!(BODY_BUF) };
        let res = open_local_envelope(&key, &env[..got], &mut subj[..], &mut body[..]);
        wipe(&mut env[..got]);
        wipe(&mut key);
        match res {
            Ok((_h, sl, bl)) => {
                if contains(&subj[..sl], q) || contains(&body[..bl], q) {
                    print_u64(mid as u64);
                    print("      ");
                    print_bytes(id_slice(&sender));
                    print("   ");
                    print_safe(&subj[..sl]);
                    print("\n");
                    hits += 1;
                }
            }
            Err(_) => unreadable += 1,
        }
        wipe(&mut subj[..]);
        wipe(&mut body[..]);
    }
    wipe(&mut pass);
    print_u64(hits as u64);
    print(" match(es); ");
    print_u64(unreadable as u64);
    print(" message(s) not readable with this passphrase (case-sensitive search)\n");
}

fn vmail_cmd_status(ep: u32) {
    match vmail_status(ep) {
        Ok(st) => {
            print("vmail: mode=");
            match st.security_mode {
                VMAIL_MODE_LOCAL_SEALED => print("LOCAL_SEALED"),
                VMAIL_MODE_TREATY_HPKE_MLS => print("TREATY_HPKE_MLS"),
                VMAIL_MODE_SMTP_TRANSPORT => print("SMTP_TRANSPORT(reserved)"),
                _ => print("UNKNOWN"),
            }
            print(" boxes=");
            print_u64(st.box_count as u64);
            print(" msgs=");
            print_u64(st.msg_count as u64);
            print(" next_id=");
            print_u64(st.next_msg_id as u64);
            print(" storage_ok=");
            print_u64(st.storage_ok as u64);
            print(" net_online=");
            print_u64(st.network_online as u64);
            print(" pid=");
            print_u64(st.owner_pid as u64);
            print("\n");
        }
        Err(e) => print_err("status", e),
    }
    let fcap = svc_lookup(FED_SVC_NAME);
    if fcap > 0 {
        if let Ok(fst) = fed_status(fcap as u32) {
            print("vmail: security=[LOCAL:READY, TLS:READY, HPKE E2EE:READY, MLS E2EE:UNAVAILABLE(E_NOSYS)] fed_online=");
            print_u64(fst.online as u64);
            print(" fed_bound=");
            print_u64(fst.bound as u64);
            print(" fed_auth=");
            print_u64(fst.auth_ok as u64);
            print(" fed_mls=UNAVAILABLE(E_NOSYS)\n");
        }
        let _ = cap_close(fcap as u32);
    } else {
        print("vmail: security=[LOCAL:READY, TLS:READY, HPKE E2EE:READY, MLS E2EE:UNAVAILABLE(E_NOSYS)] fed_online=0\n");
    }
}

fn vmail_cmd_send_mls() {
    print("vmail: MLS E2EE is UNAVAILABLE (err=E_NOSYS; OpenMLS/group MLS requires std+RTC+atomic tree; use HPKE E2EE)\n");
    let fcap = svc_lookup(FED_SVC_NAME);
    if fcap > 0 {
        let fed_ep = fcap as u32;
        if fed_claim_admin(fed_ep) == E_OK {
            let mut resp = [0u8; 64];
            let rc = fed_call_shm(fed_ep, FED_OP_SEND_HPKE, b"MLS|probe|mls|probe", &mut resp);
            if let Err(e) = rc {
                print("vmail: svc_federation MLS probe returned err=");
                print_i64(e);
                print("\n");
            }
        }
        let _ = cap_close(fed_ep);
    }
}

fn parse_fed_caps(s: &[u8]) -> Option<u32> {
    if s.starts_with(b"0x") || s.starts_with(b"0X") {
        let mut v: u32 = 0;
        let hex = &s[2..];
        if hex.is_empty() {
            return None;
        }
        for &b in hex {
            let d = match b {
                b'0'..=b'9' => (b - b'0') as u32,
                b'a'..=b'f' => (b - b'a' + 10) as u32,
                b'A'..=b'F' => (b - b'A' + 10) as u32,
                _ => return None,
            };
            v = (v << 4) | d;
        }
        return Some(v);
    }
    if let Some(v) = parse_u32(s) {
        return Some(v);
    }
    let st = core::str::from_utf8(s).ok()?;
    let mut mask = 0u32;
    for part in st.split(|c| c == '+' || c == ',' || c == '|') {
        match part {
            "status" => mask |= FED_CAP_STATUS,
            "send" => mask |= FED_CAP_SEND,
            "recv" => mask |= FED_CAP_RECV,
            "dir" => mask |= FED_CAP_DIR,
            "admin" => mask |= FED_CAP_ADMIN,
            "all" => mask |= FED_CAP_ALL,
            _ => return None,
        }
    }
    if mask == 0 { None } else { Some(mask) }
}

fn vmail_fed_help() {
    print("V-Mail Native Federation (via system service veltrix.federation):\n");
    print("  vmail fed status                               live svc_federation state\n");
    print("  vmail fed stats                                zero-leak SHM/TLS/HPKE counters\n");
    print("  vmail fed config <ip> <port> <sni> <dom> <trty> configure TLS 1.3 gateway\n");
    print("  vmail fed bind <display_name>                  endpoint Ed25519 + X25519 bind\n");
    print("  vmail fed contact <alias> <id> <dom> <pk_b64>  pin trusted contact HPKE pk\n");
    print("  vmail fed sync-contact <alias> <id> <dom>      sync contact pk from Vault\n");
    print("  vmail fed contacts                             list pinned contacts\n");
    print("  vmail fed send <rcpt> <subj>[|body]            RFC9180 HPKE E2EE + Treaty send\n");
    print("  vmail fed send-mls <rcpt> <subj>               probes MLS E2EE (honest E_NOSYS)\n");
    print("  vmail fed poll                                 poll Pulse, HPKE open, real ACK\n");
    print("  vmail fed inbox | search [query]               search persisted HPKE inbox\n");
    print("  vmail fed flush                                flush persistent offline outbox\n");
    print("  vmail fed reauth | revoke                      Ed25519 re-auth or identity revoke\n");
    print("  vmail fed grant <pid> <caps> [quota]           grant scoped Federation caps\n");
    print("  vmail fed agent-test <rcpt> [subj|body]        run isolated /bin/u_fed_agent\n");
}

fn vmail_cmd_fed(vfs_ep: u32, init_ep: u32, arg: &[u8]) {
    let (sub, rest) = split_first(arg);
    if sub == b"help" {
        vmail_fed_help();
        return;
    }
    let fcap = svc_lookup(FED_SVC_NAME);
    if fcap <= 0 {
        print("vmail: service veltrix.federation unavailable\n");
        return;
    }
    let fed_ep = fcap as u32;

    if sub.is_empty() || sub == b"status" {
        match fed_status(fed_ep) {
            Ok(st) => {
                print("vmail-fed: online=");
                print_u64(st.online as u64);
                print(" bound=");
                print_u64(st.bound as u64);
                print(" auth_ok=");
                print_u64(st.auth_ok as u64);
                print(" mls=UNAVAILABLE(E_NOSYS) contacts=");
                print_u64(st.contacts as u64);
                print(" pending=");
                print_u64(st.outbox_pending as u64);
                print(" sent=");
                print_u64(st.outbox_sent as u64);
                print(" inbox=");
                print_u64(st.inbox_count as u64);
                print(" auth_denies=");
                print_u64(st.auth_denies as u64);
                print(" restarts=");
                print_u64(st.restarts as u64);
                print("\n");
            }
            Err(e) => print_err("fed status", e),
        }
        let _ = cap_close(fed_ep);
        return;
    }

    let claim_rc = fed_claim_admin(fed_ep);
    if claim_rc != E_OK {
        print_err("fed claim_admin", claim_rc);
        let _ = cap_close(fed_ep);
        return;
    }

    let mut resp = alloc::vec![0u8; 8192];
    match sub {
        b"stats" => match fed_call_shm(fed_ep, FED_OP_STATS, b"", &mut resp) {
            Ok(n) => print_safe(&resp[..n]),
            Err(e) => print_err("fed stats", e),
        },
        b"config" => {
            let (ip, r1) = split_first(rest);
            let (port, r2) = split_first(r1);
            let (sni, r3) = split_first(r2);
            let (dom, r4) = split_first(r3);
            let (trty, _) = split_first(r4);
            if ip.is_empty() || port.is_empty() || sni.is_empty() || dom.is_empty() || trty.is_empty() {
                print("usage: vmail fed config <ip> <port> <sni> <domain_id> <treaty_id>\n");
            } else {
                let mut req = alloc::vec::Vec::with_capacity(160);
                req.extend_from_slice(ip);
                req.push(b'|');
                req.extend_from_slice(port);
                req.push(b'|');
                req.extend_from_slice(sni);
                req.push(b'|');
                req.extend_from_slice(dom);
                req.push(b'|');
                req.extend_from_slice(trty);
                match fed_call_shm(fed_ep, FED_OP_CONFIG, &req, &mut resp) {
                    Ok(n) => {
                        print_safe(&resp[..n]);
                        print("\n");
                    }
                    Err(e) => print_err("fed config", e),
                }
            }
        }
        b"bind" => {
            let name = trim_ascii(rest);
            if name.is_empty() {
                print("usage: vmail fed bind <display_name>\n");
            } else {
                match fed_call_shm(fed_ep, FED_OP_IDENTITY_BIND, name, &mut resp) {
                    Ok(n) => {
                        print_safe(&resp[..n]);
                        print("\n");
                    }
                    Err(e) => print_err("fed bind", e),
                }
            }
        }
        b"contact" => {
            let (alias, r1) = split_first(rest);
            let (id, r2) = split_first(r1);
            let (dom, r3) = split_first(r2);
            let (pk, _) = split_first(r3);
            if alias.is_empty() || id.is_empty() || dom.is_empty() || pk.is_empty() {
                print("usage: vmail fed contact <alias> <identity_id> <domain_id> <hpke_pk_b64>\n");
            } else {
                let mut req = alloc::vec::Vec::with_capacity(192);
                req.extend_from_slice(alias);
                req.push(b'|');
                req.extend_from_slice(id);
                req.push(b'|');
                req.extend_from_slice(dom);
                req.push(b'|');
                req.extend_from_slice(pk);
                match fed_call_shm(fed_ep, FED_OP_CONTACT_UPSERT, &req, &mut resp) {
                    Ok(n) => {
                        print_safe(&resp[..n]);
                        print("\n");
                    }
                    Err(e) => print_err("fed contact", e),
                }
            }
        }
        b"sync-contact" => {
            let (alias, r1) = split_first(rest);
            let (id, r2) = split_first(r1);
            let (dom, _) = split_first(r2);
            if alias.is_empty() || id.is_empty() || dom.is_empty() {
                print("usage: vmail fed sync-contact <alias> <identity_id> <domain_id>\n");
            } else {
                let mut req = alloc::vec::Vec::with_capacity(128);
                req.extend_from_slice(alias);
                req.push(b'|');
                req.extend_from_slice(id);
                req.push(b'|');
                req.extend_from_slice(dom);
                match fed_call_shm(fed_ep, FED_OP_CONTACT_SYNC, &req, &mut resp) {
                    Ok(n) => {
                        print_safe(&resp[..n]);
                        print("\n");
                    }
                    Err(e) => print_err("fed sync-contact", e),
                }
            }
        }
        b"contacts" => match fed_call_shm(fed_ep, FED_OP_CONTACT_LIST, b"", &mut resp) {
            Ok(n) => print_safe(&resp[..n]),
            Err(e) => print_err("fed contacts", e),
        },
        b"send" => {
            let (rcpt, subj_rest) = split_first(rest);
            if rcpt.is_empty() || subj_rest.is_empty() {
                print("usage: vmail fed send <recipient> <subject>[|inline_body]\n");
            } else {
                let (subj, inline_body) = if let Some(bar) = subj_rest.iter().position(|&b| b == b'|') {
                    (&subj_rest[..bar], Some(&subj_rest[bar + 1..]))
                } else {
                    (subj_rest, None)
                };
                if let Some(ib) = inline_body {
                    let mut req = alloc::vec::Vec::with_capacity(16 + rcpt.len() + subj.len() + ib.len());
                    req.extend_from_slice(b"HPKE|");
                    req.extend_from_slice(rcpt);
                    req.push(b'|');
                    req.extend_from_slice(subj);
                    req.push(b'|');
                    req.extend_from_slice(ib);
                    match fed_call_shm(fed_ep, FED_OP_SEND_HPKE, &req, &mut resp) {
                        Ok(n) => {
                            print("vmail-fed: [HPKE E2EE] ");
                            print_safe(&resp[..n]);
                            print("\n");
                        }
                        Err(e) => print_err("fed send", e),
                    }
                    wipe(&mut req);
                } else {
                    let body = unsafe { &mut *addr_of_mut!(BODY_BUF) };
                    if let Some(blen) = read_body_into(body) {
                        let mut req = alloc::vec::Vec::with_capacity(16 + rcpt.len() + subj.len() + blen);
                        req.extend_from_slice(b"HPKE|");
                        req.extend_from_slice(rcpt);
                        req.push(b'|');
                        req.extend_from_slice(subj);
                        req.push(b'|');
                        req.extend_from_slice(&body[..blen]);
                        wipe(&mut body[..blen]);
                        match fed_call_shm(fed_ep, FED_OP_SEND_HPKE, &req, &mut resp) {
                            Ok(n) => {
                                print("vmail-fed: [HPKE E2EE] ");
                                print_safe(&resp[..n]);
                                print("\n");
                            }
                            Err(e) => print_err("fed send", e),
                        }
                        wipe(&mut req);
                    }
                }
            }
        }
        b"send-mls" => {
            let (rcpt, subj) = split_first(rest);
            let mut req = alloc::vec::Vec::with_capacity(64);
            req.extend_from_slice(b"MLS|");
            req.extend_from_slice(if rcpt.is_empty() { b"peer" } else { rcpt });
            req.push(b'|');
            req.extend_from_slice(if subj.is_empty() { b"mls" } else { subj });
            req.extend_from_slice(b"|probe");
            match fed_call_shm(fed_ep, FED_OP_SEND_HPKE, &req, &mut resp) {
                Ok(n) => {
                    print_safe(&resp[..n]);
                    print("\n");
                }
                Err(e) => {
                    print("vmail-fed: MLS E2EE UNAVAILABLE (err=");
                    print_i64(e);
                    print(")\n");
                }
            }
        }
        b"poll" => match fed_call_shm(fed_ep, FED_OP_POLL_INBOX, b"", &mut resp) {
            Ok(n) => {
                print_safe(&resp[..n]);
                print("\n");
            }
            Err(e) => print_err("fed poll", e),
        },
        b"inbox" | b"search" => {
            let q = trim_ascii(rest);
            match fed_call_shm(fed_ep, FED_OP_INBOX_SEARCH, q, &mut resp) {
                Ok(n) => print_safe(&resp[..n]),
                Err(e) => print_err("fed inbox", e),
            }
        }
        b"flush" => match fed_call_shm(fed_ep, FED_OP_FLUSH, b"", &mut resp) {
            Ok(n) => {
                print_safe(&resp[..n]);
                print("\n");
            }
            Err(e) => print_err("fed flush", e),
        },
        b"reauth" => match fed_call_shm(fed_ep, FED_OP_REAUTH, b"", &mut resp) {
            Ok(n) => {
                print_safe(&resp[..n]);
                print("\n");
            }
            Err(e) => print_err("fed reauth", e),
        },
        b"revoke" => match fed_call_shm(fed_ep, FED_OP_REVOKE_SELF, b"", &mut resp) {
            Ok(n) => {
                print_safe(&resp[..n]);
                print("\n");
            }
            Err(e) => print_err("fed revoke", e),
        },
        b"grant" => {
            let (pid_tok, r1) = split_first(rest);
            let (caps_tok, r2) = split_first(r1);
            let (quota_tok, _) = split_first(r2);
            let Some(pid) = parse_u32(pid_tok) else {
                print("usage: vmail fed grant <pid> <caps_hex|send+dir> [quota]\n");
                let _ = cap_close(fed_ep);
                return;
            };
            let Some(caps) = parse_fed_caps(caps_tok) else {
                print("usage: vmail fed grant <pid> <caps_hex|send+dir> [quota]\n");
                let _ = cap_close(fed_ep);
                return;
            };
            let quota = if quota_tok.is_empty() { 0 } else { parse_u32(quota_tok).unwrap_or(0) };
            let rc = fed_grant_app(fed_ep, pid, caps, quota);
            if rc == E_OK {
                print("vmail-fed: grant ok pid=");
                print_u64(pid as u64);
                print("\n");
            } else {
                print_err("fed grant", rc);
            }
        }
        b"agent-test" => {
            let (rcpt, msg_rest) = split_first(rest);
            if rcpt.is_empty() {
                print("usage: vmail fed agent-test <recipient> [subject|body]\n");
            } else {
                let (subj, body) = if msg_rest.is_empty() {
                    (&b"AgentSubj"[..], &b"Agent E2EE payload"[..])
                } else if let Some(bar) = msg_rest.iter().position(|&b| b == b'|') {
                    (&msg_rest[..bar], &msg_rest[bar + 1..])
                } else {
                    (msg_rest, &b"Agent E2EE payload"[..])
                };
                let mut job = alloc::vec::Vec::with_capacity(160);
                job.extend_from_slice(rcpt);
                job.push(b'|');
                job.extend_from_slice(subj);
                job.push(b'|');
                job.extend_from_slice(body);
                if vfs_write_file(vfs_ep, "/data/fed_agent.job", &job) < 0 {
                    print("vmail-fed: failed to write /data/fed_agent.job\n");
                } else {
                    let base_denies = fed_status(fed_ep).map(|s| s.auth_denies).unwrap_or(0);
                    let req = IpcMsg::from_bytes(INIT_OP_SPAWN_ELF, b"/bin/u_fed_agent");
                    let mut rep = IpcMsg::empty();
                    if ipc_call(init_ep, &req, &mut rep) >= 0 && rep.tag == 0 && rep.len >= 4 {
                        let cpid = u32::from_le_bytes([rep.data[0], rep.data[1], rep.data[2], rep.data[3]]);
                        // Wait for u_fed_agent's 5 default-deny assertions BEFORE granting scoped cap
                        for _ in 0..40 {
                            if fed_status(fed_ep).map(|s| s.auth_denies).unwrap_or(0) >= base_denies + 5 {
                                break;
                            }
                            sleep_ms(50);
                        }
                        let grc = fed_grant_app(fed_ep, cpid, FED_CAP_SEND | FED_CAP_DIR, 1);
                        let mut wreq = IpcMsg::empty();
                        wreq.tag = INIT_OP_WAIT_CHILD;
                        wreq.len = 4;
                        wreq.data[0..4].copy_from_slice(&cpid.to_le_bytes());
                        let mut wrep = IpcMsg::empty();
                        let wrc = ipc_call(init_ep, &wreq, &mut wrep);
                        let (ex, flt) = if wrc >= 0 && wrep.tag == 0 && wrep.len >= 12 {
                            (
                                u32::from_le_bytes([wrep.data[4], wrep.data[5], wrep.data[6], wrep.data[7]]) as i32,
                                u32::from_le_bytes([wrep.data[8], wrep.data[9], wrep.data[10], wrep.data[11]]),
                            )
                        } else {
                            (-1, 1)
                        };
                        print("vmail-fed: agent-test grant_rc=");
                        print_i64(grc);
                        print(" pid=");
                        print_u64(cpid as u64);
                        print(" exit=");
                        print_i64(ex as i64);
                        print(" faulted=");
                        print_u64(flt as u64);
                        print("\n");
                    } else {
                        print("vmail-fed: spawn /bin/u_fed_agent failed\n");
                    }
                    let _ = vfs_unlink(vfs_ep, "/data/fed_agent.job");
                }
            }
        }
        _ => vmail_fed_help(),
    }
    let _ = cap_close(fed_ep);
}

fn vmail_mail_help() {
    print("V-Mail Global Mail (SMTP/IMAP/JMAP + Federation Dual-System):\n");
    print("  vmail mail bind <email> <pw|->               bind global email to Federation ID\n");
    print("  vmail mail route <to> [auto|standard|hpke|mls] probe security channel & policy\n");
    print("  vmail mail send <to> <subj>[|body]           smart send (HPKE E2EE or STANDARD TLS)\n");
    print("  vmail mail send-std <to> <subj>[|body]       force standard SMTP/DKIM/SPF/DMARC\n");
    print("  vmail mail send-hpke <to> <subj>[|body]      force FEDERATION HPKE E2EE (sealed EL0)\n");
    print("  vmail mail send-mls <to> [subj]              probe MLS E2EE (honest E_NOSYS)\n");
    print("  vmail mail inbox [mailbox]                   list unified inbox w/ security levels\n");
    print("  vmail mail search <query>                    FTS5 full-text search across mail\n");
    print("  vmail mail read <msg_id>                     read (or locally decrypt) message\n");
}

fn vmail_mail_do_send(fed_ep: u32, mode: &[u8], rest: &[u8], resp: &mut [u8]) {
    let (to, subj_rest) = split_first(rest);
    if to.is_empty() || subj_rest.is_empty() {
        print("usage: vmail mail send <to> <subj>[|body]\n");
        return;
    }
    let (subj, inline_body) = if let Some(bar) = subj_rest.iter().position(|&b| b == b'|') {
        (&subj_rest[..bar], Some(&subj_rest[bar + 1..]))
    } else {
        (subj_rest, None)
    };
    let mut req = alloc::vec::Vec::with_capacity(256);
    req.extend_from_slice(mode);
    req.push(b'|');
    req.extend_from_slice(to);
    req.push(b'|');
    req.extend_from_slice(subj);
    req.push(b'|');
    if let Some(ib) = inline_body {
        req.extend_from_slice(ib);
    } else {
        let body = unsafe { &mut *addr_of_mut!(BODY_BUF) };
        let Some(blen) = read_body_into(body) else {
            return;
        };
        req.extend_from_slice(&body[..blen]);
        wipe(&mut body[..blen]);
    }
    match fed_call_shm(fed_ep, FED_OP_MAIL_SEND, &req, resp) {
        Ok(n) => {
            print("vmail-global: ");
            print_safe(&resp[..n]);
            print("\n");
        }
        Err(E_NOSYS) => {
            print("vmail-global: FEDERATION MLS E2EE UNAVAILABLE (E_NOSYS)\n");
        }
        Err(e) => print_err("mail send", e),
    }
    wipe(&mut req);
}

fn vmail_cmd_mail(arg: &[u8]) {
    let (sub, rest) = split_first(arg);
    if sub == b"help" || sub.is_empty() {
        vmail_mail_help();
        return;
    }
    let fcap = svc_lookup(FED_SVC_NAME);
    if fcap <= 0 {
        print("vmail: service veltrix.federation unavailable\n");
        return;
    }
    let fed_ep = fcap as u32;
    if fed_claim_admin(fed_ep) != E_OK {
        print("vmail-global: fed claim_admin denied\n");
        let _ = cap_close(fed_ep);
        return;
    }
    let mut resp = alloc::vec![0u8; 8192];
    match sub {
        b"bind" => {
            let (email, r1) = split_first(rest);
            let (pw, _) = split_first(r1);
            if email.is_empty() || pw.is_empty() {
                print("usage: vmail mail bind <email> <password|->\n");
            } else {
                let mut req = alloc::vec::Vec::with_capacity(email.len() + pw.len() + 2);
                req.extend_from_slice(email);
                req.push(b'|');
                req.extend_from_slice(pw);
                match fed_call_shm(fed_ep, FED_OP_MAIL_BIND, &req, &mut resp) {
                    Ok(n) => {
                        print("vmail-global: ");
                        print_safe(&resp[..n]);
                        print("\n");
                    }
                    Err(e) => print_err("mail bind", e),
                }
                wipe(&mut req);
            }
        }
        b"route" => {
            let (to, r1) = split_first(rest);
            let (pol, r2) = split_first(r1);
            let (sec, _) = split_first(r2);
            if to.is_empty() {
                print("usage: vmail mail route <to> [auto|standard_only|federation_required] [MLS]\n");
            } else {
                let mut req = alloc::vec::Vec::with_capacity(to.len() + pol.len() + sec.len() + 4);
                req.extend_from_slice(to);
                if !pol.is_empty() {
                    req.push(b'|');
                    req.extend_from_slice(pol);
                    if !sec.is_empty() {
                        req.push(b'|');
                        req.extend_from_slice(sec);
                    }
                }
                match fed_call_shm(fed_ep, FED_OP_MAIL_ROUTE, &req, &mut resp) {
                    Ok(n) => {
                        print("vmail-global: ");
                        print_safe(&resp[..n]);
                        print("\n");
                    }
                    Err(E_NOSYS) => {
                        print("vmail-global: ROUTE|sec=FEDERATION MLS E2EE|available=false|errno=E_NOSYS\n");
                    }
                    Err(e) => print_err("mail route", e),
                }
            }
        }
        b"send" => vmail_mail_do_send(fed_ep, b"auto", rest, &mut resp),
        b"send-std" => vmail_mail_do_send(fed_ep, b"standard", rest, &mut resp),
        b"send-hpke" => vmail_mail_do_send(fed_ep, b"hpke", rest, &mut resp),
        b"send-mls" => {
            let (to, _) = split_first(rest);
            let rcpt = if to.is_empty() { b"peer@beta.veltrix.test" } else { to };
            let mut req = alloc::vec::Vec::with_capacity(rcpt.len() + 16);
            req.extend_from_slice(b"mls|");
            req.extend_from_slice(rcpt);
            req.extend_from_slice(b"|mls|probe");
            match fed_call_shm(fed_ep, FED_OP_MAIL_SEND, &req, &mut resp) {
                Ok(n) => {
                    print_safe(&resp[..n]);
                    print("\n");
                }
                Err(E_NOSYS) => {
                    print("vmail-global: FEDERATION MLS E2EE UNAVAILABLE (E_NOSYS)\n");
                }
                Err(e) => print_err("mail send-mls", e),
            }
        }
        b"inbox" => {
            let mbox = trim_ascii(rest);
            match fed_call_shm(fed_ep, FED_OP_MAIL_INBOX, mbox, &mut resp) {
                Ok(n) => print_safe(&resp[..n]),
                Err(e) => print_err("mail inbox", e),
            }
        }
        b"search" => {
            let q = trim_ascii(rest);
            let mut req = alloc::vec::Vec::with_capacity(q.len() + 2);
            req.extend_from_slice(b"q:");
            req.extend_from_slice(q);
            match fed_call_shm(fed_ep, FED_OP_MAIL_INBOX, &req, &mut resp) {
                Ok(n) => print_safe(&resp[..n]),
                Err(e) => print_err("mail search", e),
            }
        }
        b"read" => {
            let mid = trim_ascii(rest);
            if mid.is_empty() {
                print("usage: vmail mail read <msg_id>\n");
            } else {
                match fed_call_shm(fed_ep, FED_OP_MAIL_READ, mid, &mut resp) {
                    Ok(n) => print_safe(&resp[..n]),
                    Err(e) => print_err("mail read", e),
                }
            }
        }
        _ => vmail_mail_help(),
    }
    let _ = cap_close(fed_ep);
}

fn vmail_help() {
    print("V-Mail (LOCAL + TLS + HPKE E2EE + Federation; MLS E2EE=E_NOSYS):\n");
    print("  vmail status                 live V-Mail + security levels + Federation state\n");
    print("  vmail register <box>         create mailbox (prompts password twice)\n");
    print("  vmail login <box>            authenticate this shell (prompts password)\n");
    print("  vmail logout | whoami\n");
    print("  vmail keygen                 create HPKE keypair; publish pk; wrap sk w/ password\n");
    print("  vmail pubkey [box]           show own or directory pk (64-hex)\n");
    print("  vmail peer-key <box> <hex>   trust remote pk (dual-VM / offline exchange)\n");
    print("  vmail export-sk | import-sk <64-hex-sk>  lab key transfer (+ optional wrap)\n");
    print("  vmail send <to> <subject>    [LOCAL] passphrase LOCAL_SEALED\n");
    print("  vmail send-hpke <to> <subj>  [HPKE E2EE] same-machine\n");
    print("  vmail send-hpke-tls <to> <ip>[:port] <sni> <subj>  [HPKE E2EE] TLS 1.3 peer\n");
    print("  vmail send-tls ...           [TLS] passphrase + TLS 1.3 peer\n");
    print("  vmail send-mls               [MLS E2EE] honest E_NOSYS probe\n");
    print("  vmail fed <subcmd>           native Federation gateway/HPKE (try 'vmail fed help')\n");
    print("  vmail mail <subcmd>          Global Mail SMTP/IMAP/JMAP + HPKE (try 'vmail mail help')\n");
    print("  vmail list | read | rm | search | outbox\n");
}

fn cmd_vmail(vfs_ep: u32, init_ep: u32, arg: &[u8]) {
    let (sub, rest) = split_first(arg);
    if sub == b"help" {
        vmail_help();
        return;
    }
    if sub == b"fed" {
        vmail_cmd_fed(vfs_ep, init_ep, rest);
        return;
    }
    if sub == b"mail" {
        vmail_cmd_mail(rest);
        return;
    }
    if sub == b"send-mls" {
        vmail_cmd_send_mls();
        return;
    }
    let cap = svc_lookup("veltrix.vmail");
    if cap <= 0 {
        print("vmail: service veltrix.vmail unavailable\n");
        return;
    }
    let ep = cap as u32;
    match sub {
        b"" | b"status" => vmail_cmd_status(ep),
        b"register" => vmail_cmd_register(ep, rest),
        b"login" => vmail_cmd_login(ep, rest),
        b"logout" => vmail_cmd_logout(ep),
        b"whoami" => match session_name() {
            Some(n) => {
                print_bytes(n);
                print("\n");
            }
            None => print("(not logged in)\n"),
        },
        b"keygen" => vmail_cmd_keygen(ep),
        b"pubkey" => vmail_cmd_pubkey(ep, rest),
        b"export-sk" => vmail_cmd_export_sk(),
        b"import-sk" => vmail_cmd_import_sk(ep, rest),
        b"peer-key" => vmail_cmd_peer_key(rest),
        b"send" => vmail_cmd_send(ep, rest),
        b"send-hpke" => vmail_cmd_send_hpke(ep, rest, false),
        b"send-hpke-tls" => vmail_cmd_send_hpke(ep, rest, true),
        b"send-tls" => vmail_cmd_send_tls(ep, rest),
        b"outbox" => vmail_cmd_outbox(ep),
        b"list" => vmail_cmd_list(ep, None),
        b"read" => vmail_cmd_read(ep, rest),
        b"rm" | b"delete" => vmail_cmd_rm(ep, rest),
        b"search" => vmail_cmd_search(ep, rest),
        _ => vmail_help(),
    }
    let _ = cap_close(ep);
}

fn cmd_aurum(arg: &[u8]) {
    let Some(ep) = wait_for_service(AURUM_SVC_NAME, 1000) else {
        print("aurum: service veltrix.aurum unavailable\n");
        return;
    };
    let _ = aurum_claim_owner(ep);
    let (sub, rest) = split_first(arg);
    let mut resp = [0u8; 4096];

    match sub {
        b"" | b"status" => {
            match aurum_status(ep) {
                Ok(st) => {
                    print("aurum: init=");
                    print_u64(st.initialized as u64);
                    print(" bound=");
                    print_u64(st.bound as u64);
                    print(" msgs=");
                    print_u64(st.msg_count as u64);
                    print(" letters=");
                    print_u64(st.letter_count as u64);
                    print(" memories=");
                    print_u64(st.memory_count as u64);
                    print(" seals=");
                    print_u64(st.hpke_seals as u64);
                    print(" opens=");
                    print_u64(st.hpke_opens as u64);
                    print(" vault=");
                    print_u64(st.vault_persisted as u64);
                    print(" denies=");
                    print_u64(st.auth_denies as u64);
                    print(" retired=");
                    print_u64(st.retired_domains as u64);
                    print("\n");
                }
                Err(e) => {
                    print("aurum: status err=");
                    print_i64(e);
                    print("\n");
                }
            }
        }
        b"init" => {
            match aurum_call_shm(ep, AURUM_OP_INIT_ID, rest, &mut resp) {
                Ok(n) => { print_bytes(&resp[..n]); print("\n"); }
                Err(e) => { print("aurum: init err="); print_i64(e); print("\n"); }
            }
        }
        b"bind" => {
            match aurum_call_shm(ep, AURUM_OP_BIND, rest, &mut resp) {
                Ok(n) => { print_bytes(&resp[..n]); print("\n"); }
                Err(e) => { print("aurum: bind err="); print_i64(e); print("\n"); }
            }
        }
        b"unbind" => {
            match aurum_call_shm(ep, AURUM_OP_UNBIND, b"", &mut resp) {
                Ok(n) => { print_bytes(&resp[..n]); print("\n"); }
                Err(e) => { print("aurum: unbind err="); print_i64(e); print("\n"); }
            }
        }
        b"alias" => {
            match aurum_call_shm(ep, AURUM_OP_DOMAIN_ALIAS, rest, &mut resp) {
                Ok(n) => { print_bytes(&resp[..n]); print("\n"); }
                Err(e) => { print("aurum: alias err="); print_i64(e); print("\n"); }
            }
        }
        b"seal" => {
            match aurum_call_shm(ep, AURUM_OP_SEAL_MSG, rest, &mut resp) {
                Ok(n) => { print_bytes(&resp[..n]); print("\n"); }
                Err(e) => { print("aurum: seal err="); print_i64(e); print("\n"); }
            }
        }
        b"open" => {
            match aurum_call_shm(ep, AURUM_OP_OPEN_MSG, rest, &mut resp) {
                Ok(n) => { print_bytes(&resp[..n]); print("\n"); }
                Err(e) => { print("aurum: open err="); print_i64(e); print("\n"); }
            }
        }
        b"inbox" => {
            match aurum_call_shm(ep, AURUM_OP_INBOX_LIST, rest, &mut resp) {
                Ok(n) => { print_bytes(&resp[..n]); print("\n"); }
                Err(e) => { print("aurum: inbox err="); print_i64(e); print("\n"); }
            }
        }
        b"mem-add" => {
            match aurum_call_shm(ep, AURUM_OP_MEMORY_ADD, rest, &mut resp) {
                Ok(n) => { print_bytes(&resp[..n]); print("\n"); }
                Err(e) => { print("aurum: mem-add err="); print_i64(e); print("\n"); }
            }
        }
        b"mem-list" => {
            match aurum_call_shm(ep, AURUM_OP_MEMORY_LIST, b"", &mut resp) {
                Ok(n) => { print_bytes(&resp[..n]); print("\n"); }
                Err(e) => { print("aurum: mem-list err="); print_i64(e); print("\n"); }
            }
        }
        b"book" => {
            match aurum_call_shm(ep, AURUM_OP_BOOK_STATUS, b"", &mut resp) {
                Ok(n) => { print_bytes(&resp[..n]); print("\n"); }
                Err(e) => { print("aurum: book err="); print_i64(e); print("\n"); }
            }
        }
        b"net-send" => {
            match aurum_call_shm(ep, AURUM_OP_NET_SEND, rest, &mut resp) {
                Ok(n) => { print_bytes(&resp[..n]); print("\n"); }
                Err(e) => { print("aurum: net-send err="); print_i64(e); print("\n"); }
            }
        }
        b"net-recv" => {
            match aurum_call_shm(ep, AURUM_OP_NET_RECV, rest, &mut resp) {
                Ok(n) => { print_bytes(&resp[..n]); print("\n"); }
                Err(e) => { print("aurum: net-recv err="); print_i64(e); print("\n"); }
            }
        }
        b"diag" => {
            match aurum_call_shm(ep, AURUM_OP_DIAGNOSTICS, b"", &mut resp) {
                Ok(n) => { print_bytes(&resp[..n]); print("\n"); }
                Err(e) => { print("aurum: diag err="); print_i64(e); print("\n"); }
            }
        }
        _ => {
            print("usage: aurum <status|init|bind|unbind|alias|seal|open|inbox|mem-add|mem-list|book|net-send|net-recv|diag>\n");
        }
    }
    let _ = cap_close(ep);
}

fn cmd_apps(vfs_ep: u32) {
    print("VOS Native Registered Apps:\n");
    cmd_cat(vfs_ep, b"/boot/apps/aurum.json");
}

fn execute_line(
    vfs_ep: u32,
    init_ep: u32,
    net_ep: Option<u32>,
    log_ep: Option<u32>,
    line: &[u8],
) -> bool {
    let (cmd, arg) = split_first(line);
    if cmd.is_empty() {
        return true;
    }
    match cmd {
        b"help" => cmd_help(),
        b"version" | b"uname" => cmd_version(),
        b"uptime" => cmd_uptime(),
        b"mem" => cmd_mem(),
        b"ps" => cmd_ps(),
        b"services" => cmd_services(),
        b"apps" => cmd_apps(vfs_ep),
        b"aurum" => cmd_aurum(arg),
        b"vmail" => cmd_vmail(vfs_ep, init_ep, arg),
        b"ls" => cmd_ls(vfs_ep, arg),
        b"cat" => cmd_cat(vfs_ep, arg),
        b"write" => cmd_write(vfs_ep, arg),
        b"cp" => cmd_cp(vfs_ep, arg),
        b"mv" => cmd_mv(vfs_ep, arg),
        b"rm" => cmd_rm(vfs_ep, arg),
        b"mkdir" => cmd_mkdir(vfs_ep, arg),
        b"stat" => cmd_stat(vfs_ep, arg),
        b"sync" => cmd_sync(vfs_ep),
        b"pkg" => cmd_pkg(vfs_ep, init_ep, log_ep, arg),
        b"config" => cmd_config(vfs_ep, log_ep, arg),
        b"net" => cmd_net(net_ep, arg),
        b"rng" => cmd_rng(),
        b"dmesg" => cmd_log(log_ep, b"dump"),
        b"log" => cmd_log(log_ep, arg),
        b"run" => cmd_run(init_ep, arg),
        b"clear" => print("\x1b[2J\x1b[H"),
        b"exit" => {
            print("[v_shell] exiting\n");
            return false;
        }
        _ => {
            print("unknown command: ");
            print_bytes(cmd);
            print(" (type 'help')\n");
        }
    }
    true
}

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let Some(vfs_ep) = wait_for_service("veltrix.vfs", 3000) else {
        print("[v_shell] FATAL: veltrix.vfs unavailable\n");
        exit(1);
    };
    let Some(init_ep) = wait_for_service("veltrix.init", 3000) else {
        print("[v_shell] FATAL: veltrix.init unavailable\n");
        exit(2);
    };
    let net_ep = wait_for_service("veltrix.net", 200);
    let log_ep = wait_for_service("veltrix.log", 200);

    print("[v_shell] Veltrix Shell ready (pid=");
    print_u64(getpid() as u64);
    print("). Type 'help' for commands.\n");

    let mut line = [0u8; MAX_LINE];
    loop {
        print("veltrix> ");
        let mut over = false;
        let len = read_line(&mut line[..], true, &mut over);
        if over {
            print("(line too long; ignored)\n");
            continue;
        }
        if !execute_line(vfs_ep, init_ep, net_ep, log_ep, &line[..len]) {
            exit(0);
        }
    }
}
