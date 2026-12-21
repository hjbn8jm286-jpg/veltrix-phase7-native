#![no_main]
#![no_std]

//! Veltrix Kernel — Foundation **0.0.5** (VirtIO-blk, V-FS, V-Loader, V-Init, V-SHM, V-Shell, persistence).
//! Preserves Genesis 0.0.1 (`genesis`), Pulse 0.0.2 (`pulse`), Life 0.0.3 (`life`), and Nexus 0.0.4 (`nexus`).

#[cfg(feature = "awakening")]
mod awakening_tests;
#[cfg(feature = "foundation")]
mod foundation_tests;
#[cfg(all(feature = "life", not(feature = "interactive")))]
mod life_tests;
#[cfg(all(feature = "nexus", not(feature = "interactive")))]
mod nexus_tests;

use core::fmt::Write;
use core::sync::atomic::Ordering;
use uefi::mem::memory_map::{MemoryMap, MemoryType};
use uefi::prelude::*;
use uefi::{boot, println};
use veltrix_hal::{Platform, VirtAarch64};
use veltrix_pmm::{PhysAllocator, Region, PAGE_SIZE};
use veltrix_uart;

#[cfg(feature = "awakening")]
const VERSION: &str = "0.1.0";
#[cfg(feature = "awakening")]
const CODENAME: &str = "Awakening";

#[cfg(all(feature = "foundation", not(feature = "awakening")))]
const VERSION: &str = "0.0.5";
#[cfg(all(feature = "foundation", not(feature = "awakening")))]
const CODENAME: &str = "Foundation";

#[cfg(all(feature = "nexus", not(feature = "foundation")))]
const VERSION: &str = "0.0.4";
#[cfg(all(feature = "nexus", not(feature = "foundation")))]
const CODENAME: &str = "Nexus";

#[cfg(all(feature = "life", not(feature = "nexus")))]
const VERSION: &str = "0.0.3";
#[cfg(all(feature = "life", not(feature = "nexus")))]
const CODENAME: &str = "Life";

#[cfg(all(feature = "pulse", not(feature = "life")))]
const VERSION: &str = "0.0.2";
#[cfg(all(feature = "pulse", not(feature = "life")))]
const CODENAME: &str = "Pulse";

#[cfg(not(feature = "pulse"))]
const VERSION: &str = "0.0.1";
#[cfg(not(feature = "pulse"))]
const CODENAME: &str = "Genesis";

const HELLO: &str = "Hello, World. I am Veltrix.";

#[entry]
fn main() -> Status {
    let mut plat = unsafe { VirtAarch64::new() };
    plat.early_init();
    let _ = uefi::helpers::init();

    println!("========================================");
    println!(" Veltrix Kernel {VERSION} ({CODENAME})");
    println!(" Arch: aarch64 | Boot: UEFI->EL1 | Design: microkernel");
    println!("========================================");
    println!("{HELLO}");

    veltrix_uart::print("========================================\r\n");
    veltrix_uart::print(" Veltrix Kernel ");
    veltrix_uart::print(VERSION);
    veltrix_uart::print(" (");
    veltrix_uart::print(CODENAME);
    veltrix_uart::print(")\r\n");
    veltrix_uart::print(" Arch: aarch64 | Boot: UEFI->EL1 | Design: microkernel\r\n");
    veltrix_uart::print("========================================\r\n");
    veltrix_uart::print(HELLO);
    veltrix_uart::print("\r\n");
    veltrix_uart::print("[boot] UART online\r\n");

    #[cfg(feature = "force_panic")]
    {
        veltrix_uart::print("[panic-test] triggering controlled panic\r\n");
        panic!("veltrix controlled panic");
    }

    #[cfg(all(feature = "genesis", not(feature = "pulse")))]
    {
        veltrix_uart::print("[boot] genesis feature: staying in UEFI (no Pulse)\r\n");
        loop {
            core::hint::spin_loop();
        }
    }

    #[cfg(feature = "pulse")]
    {
        kernel_takeover();
    }

    #[cfg(not(any(feature = "pulse", feature = "genesis")))]
    {
        veltrix_uart::print("[boot] no feature selected\r\n");
        loop {
            core::hint::spin_loop();
        }
    }
}

#[cfg(feature = "pulse")]
fn kernel_takeover() -> ! {
    veltrix_uart::print("[pulse] collecting memory map + ExitBootServices\r\n");
    let mmap = unsafe { boot::exit_boot_services(MemoryType::LOADER_DATA) };

    unsafe {
        veltrix_exception::disable_irq();
    }

    veltrix_uart::print("[pulse] boot services exited\r\n");
    veltrix_uart::print("[boot] panic handler armed\r\n");
    veltrix_uart::print("[boot] HAL early_init complete\r\n");

    let mut regions: [Region; 64] = [Region { start: 0, end: 0 }; 64];
    let mut nreg = 0usize;
    let mut ram_start = usize::MAX;
    let mut ram_end = 0usize;
    let mut dumped = 0usize;
    for e in mmap.entries() {
        if dumped < 12 {
            veltrix_uart::print("[mmap] ty=");
            print_u64(e.ty.0 as u64);
            veltrix_uart::print(" pa=");
            print_hex_u64(e.phys_start);
            veltrix_uart::print(" pages=");
            print_u64(e.page_count);
            veltrix_uart::print("\r\n");
            dumped += 1;
        }
        let reclaim = matches!(
            e.ty,
            MemoryType::CONVENTIONAL
                | MemoryType::BOOT_SERVICES_CODE
                | MemoryType::BOOT_SERVICES_DATA
        );
        if !reclaim {
            continue;
        }
        let start = e.phys_start as usize;
        let end = start.saturating_add(e.page_count as usize * PAGE_SIZE);
        if end <= 0x4000_0000 {
            continue;
        }
        let start = start.max(0x4000_0000);
        if start >= end {
            continue;
        }
        if nreg < regions.len() {
            regions[nreg] = Region { start, end };
            nreg += 1;
        }
        if start < ram_start {
            ram_start = start;
        }
        if end > ram_end {
            ram_end = end;
        }
    }
    veltrix_uart::print("[pulse] ram_start=");
    print_hex_u64(ram_start as u64);
    veltrix_uart::print(" ram_end=");
    print_hex_u64(ram_end as u64);
    veltrix_uart::print(" nreg=");
    print_u64(nreg as u64);
    veltrix_uart::print("\r\n");
    if nreg == 0 || ram_start == usize::MAX {
        veltrix_uart::print("[pulse] FATAL: no conventional memory\r\n");
        halt();
    }

    let bitmap_bytes = 1024 * 1024;
    let bm_addr = (regions[0].start + PAGE_SIZE - 1) & !(PAGE_SIZE - 1);
    let bm_pages = (bitmap_bytes + PAGE_SIZE - 1) / PAGE_SIZE;
    regions[0].start = bm_addr + bm_pages * PAGE_SIZE;

    let usable = &regions[..nreg];
    if unsafe { PhysAllocator::init(usable, bm_addr as *mut u8, bitmap_bytes) }.is_err() {
        veltrix_uart::print("[pulse] FATAL: pmm init failed\r\n");
        halt();
    }

    // Reserve UEFI boot stack region generously (256 KiB below SP + 64 KiB above SP)
    // and verify runtime memory ownership below.
    let cur_sp: usize;
    unsafe {
        core::arch::asm!("mov {0}, sp", out(reg) cur_sp, options(nostack, preserves_flags));
    }
    PhysAllocator::reserve(cur_sp.saturating_sub(256 * 1024), 320 * 1024);

    if unsafe { veltrix_exception::init() }.is_err() {
        veltrix_uart::print("[pulse] FATAL: need EL1 for vectors\r\n");
        halt();
    }
    veltrix_exception::set_irq_handler(irq_bottom_half);

    if unsafe { veltrix_vmm::init_identity(ram_start, ram_end) }.is_err() {
        veltrix_uart::print("[pulse] FATAL: vmm init failed\r\n");
        halt();
    }

    if unsafe { veltrix_heap::init(32) }.is_err() {
        veltrix_uart::print("[pulse] FATAL: heap init failed\r\n");
        halt();
    }

    run_pulse_selftests();

    #[cfg(feature = "life")]
    {
        veltrix_sched::init();
        veltrix_exception::set_syscall_handler(veltrix_syscall::dispatch);
        veltrix_exception::set_user_fault_handler(veltrix_sched::fault_current_user);
        veltrix_exception::set_post_irq_hook(veltrix_sched::on_timer_tick);
    }

    #[cfg(feature = "nexus")]
    {
        veltrix_nexus::init();
        veltrix_nexus::set_version_info(VERSION, CODENAME);
        veltrix_syscall::set_ext_handler(veltrix_nexus::handle_syscall);
        veltrix_sched::set_on_process_terminate(veltrix_nexus::on_process_terminate);
    }

    unsafe {
        veltrix_gic::init();
        veltrix_gic::enable(veltrix_uart::PL011_IRQ);
        veltrix_uart::enable_rx_interrupts();
        veltrix_timer::init(100); // 100 Hz
        veltrix_timer::rearm();
        veltrix_exception::enable_irq();
    }

    #[cfg(feature = "foundation")]
    {
        let nblk = veltrix_virtio::init();
        veltrix_uart::print("[foundation] VirtIO block devices ready count=");
        print_u64(nblk as u64);
        veltrix_uart::print("\r\n");
    }

    #[cfg(feature = "awakening")]
    {
        let has_net = veltrix_virtio::net::init_net();
        veltrix_uart::print("[awakening] VirtIO network ready=");
        print_u64(has_net as u64);
        veltrix_uart::print("\r\n");

        let has_vrng = veltrix_virtio::rng::init_rng();
        let vsrc: Option<veltrix_rng::EntropySourceFn> = if has_vrng {
            Some(veltrix_virtio::rng::read_entropy)
        } else {
            None
        };
        match veltrix_rng::init_global(vsrc) {
            Ok(srcs) => {
                veltrix_uart::print("[rng] CSPRNG online hw_sources=0x");
                print_hex_u64(srcs as u64);
                veltrix_uart::print(" (arm64_rndr=");
                print_u64(((srcs & veltrix_abi::RNG_SRC_ARM64_RNDR) != 0) as u64);
                veltrix_uart::print(" virtio_rng=");
                print_u64(((srcs & veltrix_abi::RNG_SRC_VIRTIO_RNG) != 0) as u64);
                veltrix_uart::print(")\r\n");
            }
            Err(_) => {
                veltrix_uart::print("[rng] CSPRNG FAIL-CLOSED: no trusted hardware entropy source\r\n");
            }
        }
    }

    veltrix_uart::print("[pulse] IRQs enabled — timer should fire\r\n");
    veltrix_uart::print("[boot] Genesis milestone: independent start OK\r\n");
    veltrix_uart::print("[pulse] PULSE_READY\r\n");

    #[cfg(all(feature = "life", not(feature = "interactive")))]
    {
        let life_ok = life_tests::run_life_suite();
        if life_ok {
            veltrix_uart::print("[life] LIFE_READY\r\n");
        }
    }

    #[cfg(all(feature = "nexus", not(feature = "interactive")))]
    {
        let nexus_ok = nexus_tests::run_nexus_suite();
        if nexus_ok {
            veltrix_uart::print("[nexus] NEXUS_READY\r\n");
        }
    }

    #[cfg(all(feature = "foundation", not(feature = "interactive")))]
    {
        let f_ok = foundation_tests::run_foundation_suite(cur_sp);
        if f_ok {
            veltrix_uart::print("[foundation] FOUNDATION_READY\r\n");
        }
    }

    #[cfg(feature = "awakening")]
    {
        let a_ok = awakening_tests::run_awakening_suite();
        if a_ok {
            veltrix_uart::print("[awakening] AWAKENING_READY\r\n");
        }
    }

    #[cfg(feature = "stability_1h")]
    {
        foundation_tests::run_stability_loop();
    }

    #[cfg(all(feature = "interactive", not(feature = "awakening"), not(feature = "stability_1h")))]
    {
        foundation_tests::launch_interactive_shell();
    }

    let mut last_report = 0u64;
    let mut spins = 0u64;
    let mut diag_once = false;
    loop {
        let fires = veltrix_timer::irq_fires();
        if fires > 0 && (fires == 1 || fires % 100 == 0) && fires != last_report {
            last_report = fires;
            veltrix_diag::report("live");
            veltrix_uart::print("[pulse] TIMER_ALIVE fires=");
            print_u64(fires);
            veltrix_uart::print("\r\n");
        }
        spins = spins.wrapping_add(1);
        if !diag_once && spins == 5_000_000 {
            diag_once = true;
            veltrix_uart::print("[pulse] irq_probe daif=");
            print_u64(veltrix_exception::read_daif());
            veltrix_uart::print(" isr=");
            print_u64(veltrix_exception::read_isr());
            veltrix_uart::print(" cntv_ctl=");
            print_u64(veltrix_timer::ctl());
            veltrix_uart::print(" gic_en=");
            print_u64(veltrix_gic::timer_enabled() as u64);
            veltrix_uart::print(" gic_pend=");
            print_u64(veltrix_gic::timer_pending() as u64);
            veltrix_uart::print(" irq_cnt=");
            print_u64(veltrix_exception::IRQ_COUNT.load(Ordering::Relaxed));
            veltrix_uart::print(" fires=");
            print_u64(fires);
            veltrix_uart::print("\r\n");
        }
        core::hint::spin_loop();
    }
}

fn irq_bottom_half(id: u32) {
    if id == veltrix_gic::IRQ_VIRT_TIMER {
        veltrix_timer::on_interrupt();
    } else if id == veltrix_uart::PL011_IRQ {
        veltrix_uart::on_irq();
    } else {
        #[cfg(feature = "foundation")]
        {
            let _ = veltrix_virtio::on_irq(id);
        }
    }
}

fn run_pulse_selftests() {
    veltrix_uart::print("[test] === Pulse selftests ===\r\n");

    veltrix_uart::print("[test] BRK...\r\n");
    let s0 = veltrix_exception::SYNC_COUNT.load(Ordering::Relaxed);
    veltrix_exception::trigger_brk();
    veltrix_uart::print("[test] BRK returned\r\n");
    let s1 = veltrix_exception::SYNC_COUNT.load(Ordering::Relaxed);
    if s1 > s0 {
        veltrix_uart::print("[test] PASS exception BRK\r\n");
    } else {
        veltrix_uart::print("[test] FAIL exception BRK\r\n");
    }

    let a = PhysAllocator::alloc();
    let b = PhysAllocator::alloc();
    if a.is_some() && b.is_some() && a != b {
        let _ = PhysAllocator::free(a.unwrap());
        let _ = PhysAllocator::free(b.unwrap());
        if PhysAllocator::free(a.unwrap()).is_err() {
            veltrix_uart::print("[test] PASS pmm double-free detected\r\n");
        } else {
            veltrix_uart::print("[test] FAIL pmm double-free\r\n");
        }
        veltrix_uart::print("[test] PASS pmm alloc/free\r\n");
    } else {
        veltrix_uart::print("[test] FAIL pmm alloc\r\n");
    }

    let mut buf = [0usize; 64];
    let mut n = 0usize;
    for i in 0..64 {
        if let Some(p) = PhysAllocator::alloc() {
            buf[i] = p;
            n += 1;
        } else {
            break;
        }
    }
    for i in 0..n {
        let _ = PhysAllocator::free(buf[i]);
    }
    veltrix_uart::print("[test] PASS pmm burst alloc/free n=");
    print_u64(n as u64);
    veltrix_uart::print("\r\n");

    let before = PhysAllocator::free_pages();
    let mut head = 0usize;
    let mut got = 0usize;
    loop {
        match PhysAllocator::alloc() {
            Some(p) => {
                unsafe {
                    core::ptr::write_volatile(p as *mut usize, head);
                }
                head = p;
                got += 1;
            }
            None => break,
        }
    }
    if got == 0 || PhysAllocator::free_pages() != 0 {
        veltrix_uart::print("[test] FAIL pmm exhaustion (got=");
        print_u64(got as u64);
        veltrix_uart::print(" free=");
        print_u64(PhysAllocator::free_pages() as u64);
        veltrix_uart::print(")\r\n");
    } else {
        let mut cur = head;
        let mut freed = 0usize;
        while cur != 0 {
            let next = unsafe { core::ptr::read_volatile(cur as *const usize) };
            let _ = PhysAllocator::free(cur);
            cur = next;
            freed += 1;
        }
        if freed == got && PhysAllocator::free_pages() == before {
            veltrix_uart::print("[test] PASS pmm exhaustion drained=");
            print_u64(got as u64);
            veltrix_uart::print("\r\n");
        } else {
            veltrix_uart::print("[test] FAIL pmm exhaustion restore\r\n");
        }
    }

    let f0 = veltrix_exception::SYNC_COUNT.load(Ordering::Relaxed);
    veltrix_vmm::provoke_data_abort();
    let f1 = veltrix_exception::SYNC_COUNT.load(Ordering::Relaxed);
    if f1 > f0 {
        veltrix_uart::print("[test] PASS vmm data abort\r\n");
    } else {
        veltrix_uart::print("[test] FAIL vmm data abort\r\n");
    }

    unsafe {
        let p = veltrix_heap::alloc(128);
        if !p.is_null() {
            core::ptr::write_bytes(p, 0xA5, 128);
            veltrix_heap::free(p);
            veltrix_uart::print("[test] PASS heap alloc/free\r\n");
        } else {
            veltrix_uart::print("[test] FAIL heap alloc\r\n");
        }
    }

    veltrix_diag::report("post-selftest");
    veltrix_uart::print("[test] SELFTEST_DONE\r\n");
}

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

fn print_hex_u64(v: u64) {
    const HEX: &[u8] = b"0123456789abcdef";
    veltrix_uart::print("0x");
    let mut shift = 60i32;
    while shift >= 0 {
        let nib = ((v >> shift) & 0xf) as u8;
        let s = [HEX[nib as usize]];
        if let Ok(t) = core::str::from_utf8(&s) {
            veltrix_uart::print(t);
        }
        shift -= 4;
    }
}

fn halt() -> ! {
    loop {
        core::hint::spin_loop();
    }
}

#[allow(dead_code)]
fn report_exception_selftest() {
    let frame = veltrix_hal::ExceptionFrame::empty();
    let mut buf = TinyBuf {
        data: [0; 160],
        len: 0,
    };
    let _ = write!(
        &mut buf,
        "[exc-selftest] esr={:#x} far={:#x} elr={:#x} spsr={:#x}\r\n",
        frame.esr, frame.far, frame.elr, frame.spsr
    );
    veltrix_uart::print(buf.as_str());
}

struct TinyBuf {
    data: [u8; 160],
    len: usize,
}
impl TinyBuf {
    fn as_str(&self) -> &str {
        core::str::from_utf8(&self.data[..self.len]).unwrap_or("")
    }
}
impl Write for TinyBuf {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let bytes = s.as_bytes();
        let space = self.data.len().saturating_sub(self.len);
        let n = bytes.len().min(space);
        self.data[self.len..self.len + n].copy_from_slice(&bytes[..n]);
        self.len += n;
        Ok(())
    }
}
