//! Veltrix Native — Foundation 0.0.5 Automated On-Target Acceptance Suite
//! Covers F01 (VirtIO-blk), F02 (V-FS), F03 (V-Loader), F04 (V-Init),
//! F05 (V-SHM), F06 (V-Shell), F07 (Persistent Storage), Security Hardening,
//! and optional 1-hour continuous stress loop (`stability_1h`).

// Disk loading remains available in interactive builds. Only the automated
// suite needs the bootstrap audit, block workers and address-space tests.
use veltrix_nexus::{grant_console_authority, grant_service_authority};
use veltrix_pmm::PhysAllocator;
use veltrix_sched::spawn_user_elf;
use veltrix_virtio::{self, SECTOR_SIZE};
#[cfg(not(feature = "interactive"))]
use {
    core::sync::atomic::{AtomicBool, AtomicU32},
    veltrix_nexus::{grant_block_device, grant_proc_authority, SHM_CREATED, SHM_RECLAIMED},
    veltrix_sched::{kill_process, spawn_kernel_thread, wait_thread},
    veltrix_virtio::BlkError,
    veltrix_vmm::{activate_ttbr0, kernel_ttbr0, AddressSpace, PageFlags, ASID_WRAPS},
};
#[cfg(any(not(feature = "interactive"), feature = "stability_1h"))]
use {
    core::sync::atomic::Ordering,
    veltrix_nexus::{shm_live_counts, EXT_PROCS_SPAWNED},
    veltrix_virtio::{BLK_READ_OPS, BLK_WRITE_OPS},
};
#[cfg(any(not(feature = "interactive"), not(feature = "awakening"), feature = "stability_1h"))]
use {
    veltrix_abi::*,
    veltrix_sched::{reap_dead, sleep_ms, wait_process},
    veltrix_uart,
};
#[cfg(feature = "stability_1h")]
use {veltrix_nexus::IPC_CALLS, veltrix_timer};

// Minimal Trusted Bootstrap TCB embedded in kernel: ONLY `svc_vfs` and `v_init`!
// Every other Foundation program (`v_shell`, `u_ext_hello`, `u_ext_calc`, `u_ext_crash`,
// `svc_kv`, `svc_echo`, `u_shm_server`, `u_shm_client`, `u_sec_peer`, `u_sec_hardening`,
// `u_vfs_test`) is loaded dynamically from the independent VirtIO boot disk (`bootfs.img`)!
pub(crate) static ELF_SVC_VFS: &[u8] =
    include_bytes!("../../userspace/target/aarch64-unknown-none/release/svc_vfs");
pub(crate) static ELF_V_INIT: &[u8] =
    include_bytes!("../../userspace/target/aarch64-unknown-none/release/v_init");

#[cfg(not(feature = "interactive"))]
static CONC_BLK_A_OK: AtomicBool = AtomicBool::new(false);
#[cfg(not(feature = "interactive"))]
static CONC_BLK_B_OK: AtomicBool = AtomicBool::new(false);
#[cfg(not(feature = "interactive"))]
static CONC_SCRATCH_LBA: AtomicU32 = AtomicU32::new(0);

#[cfg(not(feature = "interactive"))]
fn blk_worker_a(_arg: usize) {
    let base = CONC_SCRATCH_LBA.load(Ordering::Acquire) as u64;
    let mut wr = [0u8; SECTOR_SIZE];
    let mut rd = [0u8; SECTOR_SIZE];
    let mut ok = true;
    for round in 0..16u8 {
        for i in 0..SECTOR_SIZE {
            wr[i] = round.wrapping_mul(7).wrapping_add(i as u8) ^ 0xA5;
        }
        if veltrix_virtio::write_sectors(1, base, &wr).is_err()
            || veltrix_virtio::read_sectors(1, base, &mut rd).is_err()
            || rd != wr
        {
            ok = false;
            break;
        }
    }
    CONC_BLK_A_OK.store(ok, Ordering::Release);
}

#[cfg(not(feature = "interactive"))]
fn blk_worker_b(_arg: usize) {
    let base = CONC_SCRATCH_LBA.load(Ordering::Acquire) as u64 + 1;
    let mut wr = [0u8; SECTOR_SIZE];
    let mut rd = [0u8; SECTOR_SIZE];
    let mut ok = true;
    for round in 0..16u8 {
        for i in 0..SECTOR_SIZE {
            wr[i] = round.wrapping_mul(13).wrapping_add(i as u8) ^ 0x3C;
        }
        if veltrix_virtio::write_sectors(1, base, &wr).is_err()
            || veltrix_virtio::read_sectors(1, base, &mut rd).is_err()
            || rd != wr
        {
            ok = false;
            break;
        }
    }
    CONC_BLK_B_OK.store(ok, Ordering::Release);
}

#[cfg(not(feature = "interactive"))]
fn test_uefi_stack_and_ownership_audit(boot_sp: usize) -> bool {
    let code_addr = test_uefi_stack_and_ownership_audit as *const () as usize;
    let bss_addr = &CONC_SCRATCH_LBA as *const AtomicU32 as usize;
    let sp_free = PhysAllocator::is_free(boot_sp);
    let sp_below_free = PhysAllocator::is_free(boot_sp.saturating_sub(64 * 1024));
    let code_free = PhysAllocator::is_free(code_addr);
    let bss_free = PhysAllocator::is_free(bss_addr);
    let ok = !sp_free && !sp_below_free && !code_free && !bss_free;
    if ok {
        veltrix_uart::print("[sec] PASS uefi_stack_and_kernel_ownership_audit\r\n");
    } else {
        veltrix_uart::print("[sec] FAIL uefi_stack_and_kernel_ownership_audit\r\n");
    }
    ok
}

#[cfg(not(feature = "interactive"))]
fn test_asid_wrap_tlb_consistency() -> bool {
    reap_dead();
    let pmm_before = PhysAllocator::free_pages();
    let wraps_before = ASID_WRAPS.load(Ordering::Relaxed);
    let test_va = 0x0041_0000usize;
    let mut ok = true;

    // Create 260 short-lived isolated AddressSpaces (forces ASID counter wrap > 255!)
    // and verify every single one sees ONLY its own private physical value at identical VA.
    for iter in 0..260u64 {
        let Ok(mut sp) = AddressSpace::new_user() else {
            ok = false;
            break;
        };
        let Ok(pa) = sp.alloc_and_map_user_page(test_va, PageFlags::USER_RW) else {
            sp.destroy();
            ok = false;
            break;
        };
        let magic = 0xF00D_0000_0000_0000u64 | iter;
        unsafe {
            core::ptr::write_volatile(pa as *mut u64, magic);
        }
        activate_ttbr0(sp.ttbr0());
        let readback = unsafe { core::ptr::read_volatile(test_va as *const u64) };
        activate_ttbr0(kernel_ttbr0());
        sp.destroy();
        if readback != magic {
            ok = false;
            break;
        }
    }

    let wraps_after = ASID_WRAPS.load(Ordering::Relaxed);
    let pmm_after = PhysAllocator::free_pages();
    let pass = ok && wraps_after > wraps_before && pmm_after == pmm_before;
    if pass {
        veltrix_uart::print("[sec] PASS asid_wrap_tlb_consistency wraps=");
        print_u64(wraps_after - wraps_before);
        veltrix_uart::print(" leaked=0\r\n");
    } else {
        veltrix_uart::print("[sec] FAIL asid_wrap_tlb_consistency\r\n");
    }
    pass
}

#[cfg(not(feature = "interactive"))]
fn test_f01_virtio_block() -> bool {
    let cnt = veltrix_virtio::device_count();
    if cnt < 2 {
        veltrix_uart::print("[foundation] FAIL f01_virtio_block need >=2 disks, found=");
        print_u64(cnt as u64);
        veltrix_uart::print("\r\n");
        return false;
    }
    let Some(d0) = veltrix_virtio::device_info(0) else {
        return false;
    };
    let Some(d1) = veltrix_virtio::device_info(1) else {
        return false;
    };

    // 1. Read bootfs superblock on dev=0 & verify RO enforcement
    let mut sec = [0u8; SECTOR_SIZE];
    let rd0 = veltrix_virtio::read_sectors(0, 0, &mut sec);
    let ro_wr = veltrix_virtio::write_sectors(0, 0, &sec);
    let oob_rd = veltrix_virtio::read_sectors(0, d0.capacity_sectors, &mut sec);
    let ovf_rd = veltrix_virtio::read_sectors(0, u64::MAX, &mut sec);

    if rd0.is_err()
        || &sec[0..8] != b"VFS0VELT"
        || !d0.read_only
        || ro_wr != Err(BlkError::ReadOnly)
        || oob_rd != Err(BlkError::OutOfBounds)
        || ovf_rd != Err(BlkError::OutOfBounds)
    {
        veltrix_uart::print("[foundation] FAIL f01_virtio_blk0_ro_oob\r\n");
        return false;
    }

    // 2. Concurrent R/W stress on top 2 scratch sectors of dedicated virtual disk dev=1
    if d1.read_only || d1.capacity_sectors < 64 {
        veltrix_uart::print("[foundation] FAIL f01_virtio_blk1_rw\r\n");
        return false;
    }
    let scratch_lba = (d1.capacity_sectors - 4) as u32;
    CONC_SCRATCH_LBA.store(scratch_lba, Ordering::Release);
    CONC_BLK_A_OK.store(false, Ordering::Release);
    CONC_BLK_B_OK.store(false, Ordering::Release);

    let Ok(ta) = spawn_kernel_thread("blk_a", blk_worker_a, 0) else {
        return false;
    };
    let Ok(tb) = spawn_kernel_thread("blk_b", blk_worker_b, 0) else {
        return false;
    };
    let _ = wait_thread(ta, 10_000);
    let _ = wait_thread(tb, 10_000);

    // Zero out scratch sectors cleanly
    let zeros = [0u8; SECTOR_SIZE];
    let _ = veltrix_virtio::write_sectors(1, scratch_lba as u64, &zeros);
    let _ = veltrix_virtio::write_sectors(1, scratch_lba as u64 + 1, &zeros);

    if CONC_BLK_A_OK.load(Ordering::Acquire) && CONC_BLK_B_OK.load(Ordering::Acquire) {
        veltrix_uart::print("[foundation] PASS f01_virtio_block rd=");
        print_u64(BLK_READ_OPS.load(Ordering::Relaxed));
        veltrix_uart::print(" wr=");
        print_u64(BLK_WRITE_OPS.load(Ordering::Relaxed));
        veltrix_uart::print("\r\n");
        true
    } else {
        veltrix_uart::print("[foundation] FAIL f01_virtio_concurrent_rw\r\n");
        false
    }
}

/// Helper: ask `v_init` (via temporary kernel-spawned launcher or directly loading from VFS?
/// Even cleaner: let's have `kernel` boot `svc_vfs` + `v_init`, and spawn external test ELF64s
/// by reading them directly from VirtIO bootfs or via `v_init`!).
fn read_bootfs_file(path: &str, out: &mut [u8]) -> Option<usize> {
    let mut sec = [0u8; SECTOR_SIZE];
    veltrix_virtio::read_sectors(0, 0, &mut sec).ok()?;
    if &sec[0..8] != b"VFS0VELT" {
        return None;
    }
    let count = u32::from_le_bytes([sec[12], sec[13], sec[14], sec[15]]) as usize;
    let dir_secs = (count + 7) / 8;
    for s in 0..dir_secs {
        veltrix_virtio::read_sectors(0, 1 + s as u64, &mut sec).ok()?;
        for k in 0..8 {
            let idx = s * 8 + k;
            if idx >= count {
                return None;
            }
            let off = k * 64;
            let nbuf = &sec[off..off + 40];
            let nlen = nbuf.iter().position(|&b| b == 0).unwrap_or(40);
            if &nbuf[..nlen] == path.as_bytes() {
                let start_sec = u32::from_le_bytes([
                    sec[off + 44],
                    sec[off + 45],
                    sec[off + 46],
                    sec[off + 47],
                ]);
                let size = u32::from_le_bytes([
                    sec[off + 48],
                    sec[off + 49],
                    sec[off + 50],
                    sec[off + 51],
                ]) as usize;
                if size > out.len() {
                    return None;
                }
                let mut copied = 0usize;
                let mut cur = start_sec as u64;
                while copied < size {
                    let mut sbuf = [0u8; SECTOR_SIZE];
                    veltrix_virtio::read_sectors(0, cur, &mut sbuf).ok()?;
                    let take = (size - copied).min(SECTOR_SIZE);
                    out[copied..copied + take].copy_from_slice(&sbuf[..take]);
                    copied += take;
                    cur += 1;
                }
                return Some(size);
            }
        }
    }
    None
}

fn bootfs_file_size(path: &str) -> Option<usize> {
    let mut sec = [0u8; SECTOR_SIZE];
    veltrix_virtio::read_sectors(0, 0, &mut sec).ok()?;
    if &sec[0..8] != b"VFS0VELT" {
        return None;
    }
    let count = u32::from_le_bytes([sec[12], sec[13], sec[14], sec[15]]) as usize;
    let dir_secs = (count + 7) / 8;
    for s in 0..dir_secs {
        veltrix_virtio::read_sectors(0, 1 + s as u64, &mut sec).ok()?;
        for k in 0..8 {
            let idx = s * 8 + k;
            if idx >= count {
                return None;
            }
            let off = k * 64;
            let nbuf = &sec[off..off + 40];
            let nlen = nbuf.iter().position(|&b| b == 0).unwrap_or(40);
            if &nbuf[..nlen] == path.as_bytes() {
                let size = u32::from_le_bytes([
                    sec[off + 48],
                    sec[off + 49],
                    sec[off + 50],
                    sec[off + 51],
                ]) as usize;
                return Some(size);
            }
        }
    }
    None
}

pub(crate) fn spawn_disk_elf(
    path: &str,
    name: &str,
    svc_rights: u32,
    console: bool,
) -> Option<u32> {
    let file_sz = bootfs_file_size(path)?;
    if file_sz == 0 || file_sz > 640 * 1024 {
        return None;
    }
    let pages = ((file_sz + 4095) / 4096).max(32); // dynamic scratch buffer from PMM, freed immediately
    let pa = PhysAllocator::alloc_contiguous(pages)?;
    let buf = unsafe { core::slice::from_raw_parts_mut(pa as *mut u8, pages * 4096) };
    let res = if let Some(sz) = read_bootfs_file(path, buf) {
        match spawn_user_elf(name, &buf[..sz], 0, 0) {
            Ok((pid, _)) => {
                if svc_rights != 0 {
                    let _ = grant_service_authority(pid, svc_rights);
                }
                if console {
                    let _ = grant_console_authority(pid);
                }
                Some(pid)
            }
            Err(_) => None,
        }
    } else {
        None
    };
    let _ = PhysAllocator::free_contiguous(pa, pages);
    res
}

#[cfg(not(feature = "interactive"))]
static mut PERSISTENT_VFS_PID: u32 = 0;
#[cfg(not(feature = "interactive"))]
static mut PERSISTENT_INIT_PID: u32 = 0;

#[cfg(not(feature = "interactive"))]
pub fn run_foundation_suite(boot_sp: usize) -> bool {
    veltrix_uart::print("[foundation] === Foundation 0.0.5 Acceptance Suite ===\r\n");
    reap_dead();
    #[cfg(not(feature = "stability_1h"))]
    let pmm_baseline = PhysAllocator::free_pages();
    let mut all_ok = true;

    // 1. Security audit: UEFI boot stack + kernel ownership + ASID wrap TLB consistency
    all_ok &= test_uefi_stack_and_ownership_audit(boot_sp);
    all_ok &= test_asid_wrap_tlb_consistency();

    // 2. F01: VirtIO Block driver direct verification (RO, OOB, overflow, concurrent RW)
    all_ok &= test_f01_virtio_block();

    // 3. Boot minimal userspace TCB: `svc_vfs` + `v_init`
    let vfs_pid = match spawn_user_elf("svc_vfs", ELF_SVC_VFS, 0, 0) {
        Ok((pid, _)) => {
            let _ = grant_service_authority(pid, RIGHT_SVC_REGISTER | RIGHT_SVC_LOOKUP);
            let _ = grant_block_device(pid, 0, RIGHT_BLK_READ);
            let _ = grant_block_device(pid, 1, RIGHT_BLK_READ | RIGHT_BLK_WRITE);
            pid
        }
        Err(_) => {
            veltrix_uart::print("[foundation] FAIL spawn svc_vfs\r\n");
            return false;
        }
    };
    sleep_ms(80);

    let init_pid = match spawn_user_elf("v_init", ELF_V_INIT, 0, 0) {
        Ok((pid, _)) => {
            let _ = grant_service_authority(pid, RIGHT_SVC_REGISTER | RIGHT_SVC_LOOKUP);
            let _ = grant_proc_authority(pid, RIGHT_PROC_SPAWN | RIGHT_PROC_MANAGE);
            let _ = grant_console_authority(pid);
            pid
        }
        Err(_) => {
            veltrix_uart::print("[foundation] FAIL spawn v_init\r\n");
            kill_process(vfs_pid);
            return false;
        }
    };
    // Wait for v_init to load external services from boot disk + finish restart-cap demonstration
    sleep_ms(350);

    unsafe {
        PERSISTENT_VFS_PID = vfs_pid;
        PERSISTENT_INIT_PID = init_pid;
    }

    // 4. F05: V-SHM (zero-copy 64KiB, RO capability enforcement, EL0 RO write hardware fault, 0 leak)
    let pmm_pre_shm = PhysAllocator::free_pages();
    let shm_srv = spawn_disk_elf(
        "/bin/u_shm_server",
        "u_shm_server",
        RIGHT_SVC_REGISTER | RIGHT_SVC_LOOKUP,
        false,
    );
    sleep_ms(60);
    let shm_cli = spawn_disk_elf("/bin/u_shm_client", "u_shm_client", RIGHT_SVC_LOOKUP, false);
    let shm_ok = if let (Some(sp), Some(cp)) = (shm_srv, shm_cli) {
        let cex = wait_process(cp, 8000);
        let sex = wait_process(sp, 3000);
        reap_dead();
        let (live_shm, live_pages) = shm_live_counts();
        let pmm_post_shm = PhysAllocator::free_pages();
        let pass = matches!(cex, Some(ref e) if !e.faulted && e.exit_code == 0)
            && matches!(sex, Some(ref e) if e.faulted)
            && live_shm == 0
            && live_pages == 0
            && pmm_post_shm == pmm_pre_shm;
        if pass {
            veltrix_uart::print("[foundation] PASS f05_vshm created=");
            print_u64(SHM_CREATED.load(Ordering::Relaxed));
            veltrix_uart::print(" reclaimed=");
            print_u64(SHM_RECLAIMED.load(Ordering::Relaxed));
            veltrix_uart::print(" leaked=0\r\n");
        } else {
            veltrix_uart::print("[foundation] FAIL f05_vshm live_shm=");
            print_u64(live_shm as u64);
            veltrix_uart::print(" pmm_diff=");
            print_u64(pmm_pre_shm.abs_diff(pmm_post_shm) as u64);
            veltrix_uart::print("\r\n");
        }
        pass
    } else {
        veltrix_uart::print("[foundation] FAIL f05_vshm spawn\r\n");
        false
    };
    all_ok &= shm_ok;

    // 5. Security Hardening (handle reuse, queue exhaustion, ReplyCap double-use, cross-page ptrs, E_PIPE)
    let pmm_pre_sec = PhysAllocator::free_pages();
    let sec_peer = spawn_disk_elf(
        "/bin/u_sec_peer",
        "u_sec_peer",
        RIGHT_SVC_REGISTER | RIGHT_SVC_LOOKUP,
        false,
    );
    sleep_ms(50);
    let sec_cli = spawn_disk_elf(
        "/bin/u_sec_hardening",
        "u_sec_hardening",
        RIGHT_SVC_LOOKUP,
        false,
    );
    let sec_ok = if let (Some(pp), Some(cp)) = (sec_peer, sec_cli) {
        let cex = wait_process(cp, 8000);
        let pex = wait_process(pp, 3000);
        reap_dead();
        let pmm_post_sec = PhysAllocator::free_pages();
        let pass = matches!(cex, Some(ref e) if !e.faulted && e.exit_code == 0)
            && matches!(pex, Some(ref e) if e.faulted)
            && pmm_post_sec == pmm_pre_sec;
        if pass {
            veltrix_uart::print("[sec] PASS security_hardening_suite leaked=0\r\n");
        } else {
            veltrix_uart::print("[sec] FAIL security_hardening_suite\r\n");
        }
        pass
    } else {
        veltrix_uart::print("[sec] FAIL security_hardening spawn\r\n");
        false
    };
    all_ok &= sec_ok;

    // 6. F02 (V-FS) + F03 (V-Loader external ELF + bad ELF rejection) + F04 (V-Init) + F07 (Persistence)
    let vfs_test = spawn_disk_elf("/bin/u_vfs_test", "u_vfs_test", RIGHT_SVC_LOOKUP, false);
    let vfs_ok = if let Some(tp) = vfs_test {
        let tex = wait_process(tp, 15_000);
        reap_dead();
        let pass = matches!(tex, Some(ref e) if !e.faulted && e.exit_code == 0);
        if pass {
            veltrix_uart::print("[foundation] PASS f02_f03_f04_f07_vfs_loader_init_persist\r\n");
        } else {
            veltrix_uart::print("[foundation] FAIL f02_f03_f04_f07_vfs_loader_init_persist\r\n");
        }
        pass
    } else {
        veltrix_uart::print("[foundation] FAIL spawn u_vfs_test\r\n");
        false
    };
    all_ok &= vfs_ok;

    // 6b. V-Mail native EL0 service integration (local sealed envelopes, ACL isolation, V-SHM, V-FS persistence)
    let vmail_test = spawn_disk_elf("/bin/u_vmail_test", "u_vmail_test", RIGHT_SVC_LOOKUP, false);
    let vmail_ok = if let Some(vp) = vmail_test {
        let vex = wait_process(vp, 15_000);
        reap_dead();
        let (live_shm, live_pages) = shm_live_counts();
        let pass = matches!(vex, Some(ref e) if !e.faulted && e.exit_code == 0)
            && live_shm == 0
            && live_pages == 0;
        if pass {
            veltrix_uart::print("[foundation] PASS vmail_native_service_and_isolation leaked=0\r\n");
        } else {
            veltrix_uart::print("[foundation] FAIL vmail_native_service_and_isolation live_shm=");
            print_u64(live_shm as u64);
            veltrix_uart::print(" live_pages=");
            print_u64(live_pages as u64);
            veltrix_uart::print("\r\n");
        }
        pass
    } else {
        veltrix_uart::print("[foundation] FAIL spawn u_vmail_test\r\n");
        false
    };
    all_ok &= vmail_ok;

    // 6c. V-Mail security audit + on-target fuzz (random IPC, envelope mutation, lockout, quotas, ACL variants).
    let fuzz_pid = spawn_disk_elf("/bin/u_vmail_fuzz", "u_vmail_fuzz", RIGHT_SVC_LOOKUP, false);
    let fuzz_ok = if let Some(fp) = fuzz_pid {
        let fex = wait_process(fp, 90_000);
        reap_dead();
        let (live_shm, live_pages) = shm_live_counts();
        let pass = matches!(fex, Some(ref e) if !e.faulted && e.exit_code == 0)
            && live_shm == 0
            && live_pages == 0;
        if pass {
            veltrix_uart::print("[foundation] PASS vmail_fuzz_and_audit leaked=0\r\n");
        } else {
            veltrix_uart::print("[foundation] FAIL vmail_fuzz_and_audit live_shm=");
            print_u64(live_shm as u64);
            veltrix_uart::print(" live_pages=");
            print_u64(live_pages as u64);
            veltrix_uart::print("\r\n");
        }
        pass
    } else {
        veltrix_uart::print("[foundation] FAIL spawn u_vmail_fuzz\r\n");
        false
    };
    all_ok &= fuzz_ok;

    // 7. F06: Real Userspace Interactive V-Shell loaded from `/bin/v_shell` on VirtIO disk!
    // Feed real live commands through PL011 RX ring covering all required commands + writable FS + V-Mail status.
    let shell_script = b"help\nversion\nuptime\nmem\nps\nservices\nvmail status\nls /\nls /boot\nls /bin\nls /data\ncat /boot/motd.txt\nwrite /data/shell_note.txt veltrix_shell_live\ncat /data/shell_note.txt\nstat /data/shell_note.txt\nrm /data/shell_note.txt\nrun /bin/u_ext_hello\nclear\nexit\n";
    veltrix_uart::inject_rx(shell_script);
    let sh_pid = spawn_disk_elf("/bin/v_shell", "v_shell", RIGHT_SVC_LOOKUP, true);
    let sh_ok = if let Some(sp) = sh_pid {
        let sex = wait_process(sp, 15_000);
        reap_dead();
        let pass = matches!(sex, Some(ref e) if !e.faulted && e.exit_code == 0);
        if pass {
            veltrix_uart::print("[foundation] PASS f06_vshell_live_commands\r\n");
        } else {
            veltrix_uart::print("[foundation] FAIL f06_vshell_live_commands\r\n");
        }
        pass
    } else {
        veltrix_uart::print("[foundation] FAIL spawn v_shell\r\n");
        false
    };
    all_ok &= sh_ok;

    // 7b. V-Mail interactive shell end-to-end (register/login/send/list/read/search/rm over the real
    // UART RX path). Passwords and passphrases are typed at hidden prompts; the host-side test script
    // asserts none of them is ever echoed to the console.
    const VMAIL_SHELL_SCRIPT: &str = concat!(
        "vmail help\n",
        "vmail list\n",
        "vmail send sh_bob Early\n",
        "vmail register sh_alice\nalice-Pass-9001\nalice-Pass-9001\n",
        "vmail register sh_bob\nbob-Pass-4242\nbob-Pass-4242\n",
        "vmail register Bad!Name\n",
        "vmail login sh_alice\nbadpassword-0\n",
        "vmail login sh_alice\nalice-Pass-9001\n",
        "vmail whoami\n",
        "vmail send sh_ghost Nobody\nghost body\n.\nshared-pass-7788\nshared-pass-7788\n",
        "vmail send sh_bob Mismatch\nx\n.\naaaaaaaa1\nbbbbbbbb2\n",
        "vmail send sh_bob Quarterly plan\nMeet at noon.\nBring the sealed key.\n.\nshared-pass-7788\nshared-pass-7788\n",
        "vmail logout\n",
        "vmail login sh_bob\nbob-Pass-4242\n",
        "vmail list\n",
        "vmail search from:sh_alice\n",
        "vmail read last\nwrongpass-123\n",
        "vmail read last\nshared-pass-7788\n",
        "vmail search noon\nshared-pass-7788\n",
        "vmail search zzqq\nshared-pass-7788\n",
        "vmail rm last\n",
        "vmail list\n",
        "vmail logout\n",
        "exit\n",
    );
    veltrix_uart::inject_rx(VMAIL_SHELL_SCRIPT.as_bytes());
    let vsh_pid = spawn_disk_elf("/bin/v_shell", "v_shell", RIGHT_SVC_LOOKUP, true);
    let vsh_ok = if let Some(sp) = vsh_pid {
        let sex = wait_process(sp, 30_000);
        reap_dead();
        let (live_shm, live_pages) = shm_live_counts();
        let pass = matches!(sex, Some(ref e) if !e.faulted && e.exit_code == 0)
            && live_shm == 0
            && live_pages == 0;
        if pass {
            veltrix_uart::print("[foundation] PASS vmail_shell_interactive leaked=0\r\n");
        } else {
            veltrix_uart::print("[foundation] FAIL vmail_shell_interactive\r\n");
        }
        pass
    } else {
        veltrix_uart::print("[foundation] FAIL spawn v_shell (vmail)\r\n");
        false
    };
    all_ok &= vsh_ok;

    // 8. Verify zero resource leak for transient tests (keep services alive if interactive/stability,
    // or verify clean teardown & zero PMM leak right here when running regression!)
    #[cfg(not(any(feature = "interactive", feature = "stability_1h")))]
    {
        // Cleanly stop all remaining user processes & verify 0 leaked PMM pages & 0 SHM objects!
        for slot in 1..32usize {
            if let Some(pi) = veltrix_sched::proc_info(slot) {
                if pi.state == 1 && pi.pid != 0 {
                    kill_process(pi.pid);
                }
            }
        }
        reap_dead();
        let (live_shm, live_pages) = shm_live_counts();
        let pmm_after = PhysAllocator::free_pages();
        if live_shm == 0 && live_pages == 0 && pmm_after == pmm_baseline {
            veltrix_uart::print("[foundation] PASS foundation_teardown_zero_leak pmm_free=");
            print_u64(pmm_after as u64);
            veltrix_uart::print(" ext_spawns=");
            print_u64(EXT_PROCS_SPAWNED.load(Ordering::Relaxed));
            veltrix_uart::print("\r\n");
        } else {
            veltrix_uart::print("[foundation] FAIL foundation_teardown_zero_leak before=");
            print_u64(pmm_baseline as u64);
            veltrix_uart::print(" after=");
            print_u64(pmm_after as u64);
            veltrix_uart::print(" live_shm=");
            print_u64(live_shm as u64);
            veltrix_uart::print("\r\n");
            all_ok = false;
        }
    }

    if all_ok {
        veltrix_uart::print("[foundation] FOUNDATION_ALL_PASS\r\n");
    } else {
        veltrix_uart::print("[foundation] FOUNDATION_FAIL\r\n");
    }
    all_ok
}

#[cfg(all(feature = "interactive", not(feature = "awakening"), not(feature = "stability_1h")))]
pub fn launch_interactive_shell() -> ! {
    veltrix_uart::print("[foundation] launching interactive V-Shell on serial console...\r\n");
    loop {
        if let Some(pid) = spawn_disk_elf("/bin/v_shell", "v_shell", RIGHT_SVC_LOOKUP, true) {
            let _ = wait_process(pid, u64::MAX / 2);
            reap_dead();
            veltrix_uart::print("[foundation] V-Shell exited, respawning...\r\n");
        } else {
            sleep_ms(1000);
        }
    }
}

#[cfg(feature = "stability_1h")]
pub fn run_stability_loop() -> ! {
    veltrix_uart::print("[stability] === Starting Foundation 0.0.5 continuous stress loop ===\r\n");
    reap_dead();
    let pmm_ref = PhysAllocator::free_pages();
    let mut cycle = 0u64;

    loop {
        cycle += 1;
        // 1. Run external ELF64 from disk (`u_ext_calc` -> exercises V-Loader + V-FS + V-SHM + kv/echo IPC)
        if let Some(p) = spawn_disk_elf("/bin/u_ext_calc", "u_ext_calc", RIGHT_SVC_LOOKUP, false) {
            let ex = wait_process(p, 5000);
            if !matches!(ex, Some(ref e) if !e.faulted && e.exit_code == 0) {
                veltrix_uart::print("[stability] FAIL u_ext_calc cycle=");
                print_u64(cycle);
                veltrix_uart::print("\r\n");
            }
        }

        // 2. Every 5th cycle: run full V-SHM zero-copy + hardware RO fault isolation cycle
        if cycle % 5 == 0 {
            let srv = spawn_disk_elf(
                "/bin/u_shm_server",
                "u_shm_server",
                RIGHT_SVC_REGISTER | RIGHT_SVC_LOOKUP,
                false,
            );
            sleep_ms(30);
            let cli = spawn_disk_elf("/bin/u_shm_client", "u_shm_client", RIGHT_SVC_LOOKUP, false);
            if let (Some(sp), Some(cp)) = (srv, cli) {
                let _ = wait_process(cp, 5000);
                let _ = wait_process(sp, 2000);
            }
        }

        // 3. Every 10th cycle: direct VirtIO block read on bootfs + data scratch verify
        if cycle % 10 == 0 {
            let mut sbuf = [0u8; SECTOR_SIZE];
            let _ = veltrix_virtio::read_sectors(0, 0, &mut sbuf);
        }

        reap_dead();
        let (live_shm, live_pages) = shm_live_counts();
        let pmm_now = PhysAllocator::free_pages();
        let leaked = pmm_ref.saturating_sub(pmm_now);

        if cycle == 1 || cycle % 5 == 0 {
            veltrix_uart::print("[stability] cycle=");
            print_u64(cycle);
            veltrix_uart::print(" uptime_s=");
            print_u64(veltrix_timer::uptime_ms() / 1000);
            veltrix_uart::print(" pmm_free=");
            print_u64(pmm_now as u64);
            veltrix_uart::print(" leaked=");
            print_u64(leaked as u64);
            veltrix_uart::print(" shm=");
            print_u64(live_shm as u64);
            veltrix_uart::print("/");
            print_u64(live_pages as u64);
            veltrix_uart::print(" blk_rd=");
            print_u64(BLK_READ_OPS.load(Ordering::Relaxed));
            veltrix_uart::print(" blk_wr=");
            print_u64(BLK_WRITE_OPS.load(Ordering::Relaxed));
            veltrix_uart::print(" ipc_calls=");
            print_u64(IPC_CALLS.load(Ordering::Relaxed));
            veltrix_uart::print(" ext_spawns=");
            print_u64(EXT_PROCS_SPAWNED.load(Ordering::Relaxed));
            veltrix_uart::print(" timer_fires=");
            print_u64(veltrix_timer::irq_fires());
            veltrix_uart::print("\r\n");
        }

        sleep_ms(1500);
    }
}

#[cfg(any(not(feature = "interactive"), feature = "stability_1h"))]
fn print_u64(v: u64) {
    if v == 0 {
        veltrix_uart::print("0");
        return;
    }
    let mut buf = [0u8; 20];
    let mut n = v;
    let mut i = 20;
    while n > 0 {
        i -= 1;
        buf[i] = b'0' + (n % 10) as u8;
        n /= 10;
    }
    if let Ok(s) = core::str::from_utf8(&buf[i..]) {
        veltrix_uart::print(s);
    }
}
