//! Awakening 0.1.0 (Veltrix OS Alpha) End-to-End Verification Suite.
//! Boots full Veltrix OS Alpha services (`svc_vfs`, `v_init`, `svc_log`, `svc_net`, `v_shell`)
//! and verifies all 10 Awakening capabilities live:
//!   1. Full native V-Shell
//!   2. Independent userspace ELF64 execution (from /bin & /data/apps)
//!   3. File & directory management (cp/mv/mkdir/rm/stat/sync)
//!   4. Native app package install / list / run / uninstall (incl. SDK-built app!)
//!   5. Persistent system configuration (/data/etc/system.conf)
//!   6. VirtIO-Net MMIO driver (MAC, RX/TX DMA queues, IRQ)
//!   7. Userspace TCP/IP network service (ARP, ICMP ping, UDP echo, TCP/HTTP GET)
//!   8. Userspace Syslog & Diagnostics Center (ring buffer + V-SHM dump + /data/var/syslog.log)
//!   9. Zero-leak teardown audit (unless interactive mode)

use crate::foundation_tests::{spawn_disk_elf, ELF_SVC_VFS, ELF_V_INIT};
use veltrix_abi::*;
use veltrix_nexus::{
    grant_block_device, grant_console_authority, grant_net_device, grant_proc_authority,
    grant_service_authority,
};
#[cfg(not(feature = "interactive"))]
use veltrix_nexus::shm_live_counts;
use veltrix_pmm::PhysAllocator;
use veltrix_sched::{kill_process, poll_process_exit, reap_dead, sleep_ms, spawn_user_elf};
use veltrix_uart;

fn wait_proc(pid: u32, timeout_ms: u64) -> bool {
    let deadline = veltrix_timer::uptime_ms() + timeout_ms;
    loop {
        if let Some(ex) = poll_process_exit(pid) {
            return !ex.faulted && ex.exit_code == 0;
        }
        if veltrix_timer::uptime_ms() >= deadline {
            let _ = kill_process(pid);
            return false;
        }
        sleep_ms(10);
    }
}

pub fn run_awakening_suite() -> bool {
    veltrix_uart::print("[awakening] === Awakening 0.1.0 (Veltrix OS Alpha) Suite ===\r\n");
    reap_dead();
    let pmm_start = PhysAllocator::free_pages();

    // 1. Boot V-FS & V-Init
    let vfs_pid = match spawn_user_elf("svc_vfs", ELF_SVC_VFS, 0, 0) {
        Ok((pid, _)) => {
            let _ = grant_service_authority(pid, RIGHT_SVC_REGISTER | RIGHT_SVC_LOOKUP);
            let _ = grant_block_device(pid, 0, RIGHT_BLK_READ);
            let _ = grant_block_device(pid, 1, RIGHT_BLK_READ | RIGHT_BLK_WRITE);
            pid
        }
        Err(_) => {
            veltrix_uart::print("[awakening] FAIL spawn svc_vfs\r\n");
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
            let _ = kill_process(vfs_pid);
            veltrix_uart::print("[awakening] FAIL spawn v_init\r\n");
            return false;
        }
    };
    sleep_ms(320);

    // 2. Boot isolated EL0 Syslog & Diagnostics Center (`svc_log`) from boot disk
    let log_pid = spawn_disk_elf(
        "/bin/svc_log",
        "svc_log",
        RIGHT_SVC_REGISTER | RIGHT_SVC_LOOKUP,
        false,
    );
    sleep_ms(60);

    // 3. Boot isolated EL0 TCP/IP Network Service (`svc_net`) from boot disk with NetDev capability
    let has_net = veltrix_virtio::net::is_present();
    let net_pid = if has_net {
        if let Some(pid) = spawn_disk_elf(
            "/bin/svc_net",
            "svc_net",
            RIGHT_SVC_REGISTER | RIGHT_SVC_LOOKUP,
            false,
        ) {
            let _ = grant_net_device(pid, 0, RIGHT_NET_RX | RIGHT_NET_TX);
            Some(pid)
        } else {
            None
        }
    } else {
        None
    };
    sleep_ms(100);

    #[cfg(feature = "interactive")]
    {
        let vmail_net_pid = if has_net {
            spawn_disk_elf(
                "/bin/svc_vmail_net",
                "svc_vmail_net",
                RIGHT_SVC_REGISTER | RIGHT_SVC_LOOKUP,
                false,
            )
        } else {
            None
        };
        sleep_ms(120);
        veltrix_uart::print("[awakening] Interactive Veltrix OS Alpha ready — launching V-Shell\r\n");
        let _ = (pmm_start, vfs_pid, init_pid, log_pid, net_pid, vmail_net_pid);
        loop {
            if let Some(spid) = spawn_disk_elf("/bin/v_shell", "v_shell", RIGHT_SVC_LOOKUP, true) {
                let _ = wait_proc(spid, u64::MAX / 2);
                reap_dead();
                veltrix_uart::print("[awakening] V-Shell exited, respawning...\r\n");
            } else {
                sleep_ms(1000);
            }
        }
    }

    #[cfg(not(feature = "interactive"))]
    {
    // 4. Drive full Awakening Alpha command session in real EL0 V-Shell
    let mut shell_ok = if let Some(spid) =
        spawn_disk_elf("/bin/v_shell", "v_shell", RIGHT_SVC_LOOKUP, true)
    {
        sleep_ms(60);
        let mut cmds: [&str; 31] = [
            "version\n",
            "services\n",
            "config show\n",
            "config set hostname veltrix-alpha-node1\n",
            "config get hostname\n",
            "cp /boot/motd.txt /data/motd_cp.txt\n",
            "mv /data/motd_cp.txt /data/motd_mv.txt\n",
            "cat /data/motd_mv.txt\n",
            "rm /data/motd_mv.txt\n",
            "pkg install /bin/u_ext_hello hello_app\n",
            "pkg list\n",
            "pkg run hello_app\n",
            "pkg install /bin/sdk_hello sdk_hello\n",
            "pkg run sdk_hello\n",
            "pkg uninstall hello_app\n",
            "pkg list\n",
            "net info\n",
            "net ping 10.0.2.2\n",
            "net arp\n",
            "net udp 10.0.2.2 18081 veltrix_udp_ping\n",
            "net http 10.0.2.2 18080 /health\n",
            "net ubind 7001\n",
            "net usend 0 127.0.0.1 7001 loopback_dgram_ok\n",
            "net urecv 0 500\n",
            "net usend 0 127.0.0.1 7999 nobody_home\n",
            "net uclose 0\n",
            "log write awakening_alpha_verified\n",
            "log stats\n",
            "dmesg\n",
            "log persist\n",
            "cat /data/var/syslog.log\n",
        ];
        for c in &mut cmds {
            // Skip network commands if no VirtIO-Net device attached in this run
            if !has_net && c.starts_with("net ") {
                continue;
            }
            if *c == "dmesg\n" {
                // V-Mail session (LOCAL_SEALED) driven over the real UART RX path BEFORE dmesg, so the
                // host script can prove svc_vmail's audit lines reached svc_log and that no mailbox
                // name, subject, body, password or passphrase leaked into the syslog.
                const VMAIL_CHUNKS: [&str; 10] = [
                    "vmail register aw_alice\nAwk-alice-Pw-3141\nAwk-alice-Pw-3141\n",
                    "vmail register aw_bob\nAwk-bob-Pw-2718\nAwk-bob-Pw-2718\n",
                    "vmail login aw_alice\nAwk-wrong-Pw-0000\n",
                    "vmail login aw_alice\nAwk-alice-Pw-3141\n",
                    "vmail send aw_bob AwkSubjectQx\nAWK_BODY_MARKER_Zq81\n.\nAwk-shared-Pp-1618\nAwk-shared-Pp-1618\n",
                    "vmail logout\n",
                    "vmail login aw_bob\nAwk-bob-Pw-2718\n",
                    "vmail read last\nAwk-shared-Pp-1618\n",
                    "vmail rm last\n",
                    "vmail logout\n",
                ];
                for vc in VMAIL_CHUNKS.iter() {
                    veltrix_uart::inject_rx(vc.as_bytes());
                    sleep_ms(450);
                }
            }
            veltrix_uart::inject_rx(c.as_bytes());
            if c.starts_with("net ") || c.starts_with("pkg ") {
                sleep_ms(300);
            } else {
                sleep_ms(80);
            }
        }
        veltrix_uart::inject_rx(b"exit\n");
        wait_proc(spid, 15_000)
    } else {
        false
    };

    if has_net {
        if let Some(hpid) = spawn_disk_elf("/bin/u_net_hold", "u_net_hold", RIGHT_SVC_LOOKUP, true) {
            sleep_ms(400);
            if let Some(epid) = spawn_disk_elf("/bin/u_net_evil", "u_net_evil", RIGHT_SVC_LOOKUP, true) {
                let _ = wait_proc(epid, 8_000);
            } else {
                shell_ok = false;
            }
            let _ = kill_process(hpid);
            sleep_ms(260);
        } else {
            shell_ok = false;
        }
        if let Some(npid) = spawn_disk_elf("/bin/u_net_nf", "u_net_nf", RIGHT_SVC_LOOKUP, true) {
            if !wait_proc(npid, 12_000) {
                shell_ok = false;
            }
        } else {
            shell_ok = false;
        }
        if let Some(ppid) = spawn_disk_elf("/bin/u_net_peer", "u_net_peer", RIGHT_SVC_LOOKUP, true) {
            sleep_ms(200);
            if let Some(bpid) = spawn_disk_elf("/bin/u_net_blk", "u_net_blk", RIGHT_SVC_LOOKUP, true) {
                sleep_ms(60);
                if let Some(cpid) = spawn_disk_elf("/bin/u_net_conc", "u_net_conc", RIGHT_SVC_LOOKUP, true) {
                    if !wait_proc(cpid, 8_000) {
                        shell_ok = false;
                    }
                } else {
                    shell_ok = false;
                }
                if !wait_proc(bpid, 8_000) {
                    shell_ok = false;
                }
            } else {
                shell_ok = false;
            }
            if !wait_proc(ppid, 8_000) {
                shell_ok = false;
            }
        } else {
            shell_ok = false;
        }
        if let Some(lpid) = spawn_disk_elf("/bin/u_log_inject", "u_log_inject", RIGHT_SVC_LOOKUP, true) {
            if !wait_proc(lpid, 8_000) {
                shell_ok = false;
            }
        } else {
            shell_ok = false;
        }
        if let Some(tpid) = spawn_disk_elf("/bin/u_vmail_tl", "u_vmail_tl", RIGHT_SVC_LOOKUP, true) {
            sleep_ms(400);
            if let Some(vpid) = spawn_disk_elf("/bin/u_vmail_net", "u_vmail_net", RIGHT_SVC_LOOKUP, true) {
                if !wait_proc(vpid, 12_000) {
                    shell_ok = false;
                }
            } else {
                shell_ok = false;
            }
            if !wait_proc(tpid, 10_000) {
                shell_ok = false;
            }
        } else {
            shell_ok = false;
        }
        if let Some(rpid) = spawn_disk_elf("/bin/u_vmail_rx", "u_vmail_rx", RIGHT_SVC_LOOKUP, true) {
            sleep_ms(400);
            if let Some(ppid) = spawn_disk_elf("/bin/u_vmail_poke", "u_vmail_poke", RIGHT_SVC_LOOKUP, true) {
                let _ = wait_proc(ppid, 8_000);
            } else {
                shell_ok = false;
            }
            if !wait_proc(rpid, 10_000) {
                shell_ok = false;
            }
        } else {
            shell_ok = false;
        }
        if let Some(tspid) = spawn_disk_elf("/bin/u_tls_srv", "u_tls_srv", RIGHT_SVC_LOOKUP, true) {
            sleep_ms(500);
            if let Some(tcpid) = spawn_disk_elf("/bin/u_tls_test", "u_tls_test", RIGHT_SVC_LOOKUP, true) {
                if !wait_proc(tcpid, 20_000) {
                    shell_ok = false;
                }
            } else {
                shell_ok = false;
            }
            if !wait_proc(tspid, 10_000) {
                shell_ok = false;
            }
        } else {
            shell_ok = false;
        }
    }

    // Boot and settle V-Mail TLS 1.3 daemon after u_net_nf's zero-socket assertion completes
    let vmail_net_pid = if has_net {
        let p = spawn_disk_elf(
            "/bin/svc_vmail_net",
            "svc_vmail_net",
            RIGHT_SVC_REGISTER | RIGHT_SVC_LOOKUP,
            false,
        );
        sleep_ms(450);
        p
    } else {
        None
    };

    // 5. Clean teardown & zero-leak check
    if let Some(p) = vmail_net_pid {
        let _ = kill_process(p);
        sleep_ms(40);
    }
    if let Some(p) = net_pid {
        let _ = kill_process(p);
    }
    if let Some(p) = log_pid {
        let _ = kill_process(p);
    }
    let _ = kill_process(init_pid);
    let _ = kill_process(vfs_pid);
    for slot in 1..32 {
        if let Some(pi) = veltrix_sched::proc_info(slot) {
            if pi.state == 1 && pi.pid != 0 {
                let _ = kill_process(pi.pid);
            }
        }
    }
    sleep_ms(60);
    reap_dead();
    let (live_shm, live_pages) = shm_live_counts();
    let pmm_end = PhysAllocator::free_pages();
    let leak_ok = pmm_end >= pmm_start && live_shm == 0 && live_pages == 0;

    if shell_ok && leak_ok {
        veltrix_uart::print("[awakening] PASS awakening_alpha_teardown_zero_leak pmm_free=");
        print_u64(pmm_end as u64);
        veltrix_uart::print(" leaked=0\r\n");
        veltrix_uart::print("[awakening] AWAKENING_ALL_PASS\r\n");
        true
    } else {
        veltrix_uart::print("[awakening] AWAKENING_FAIL shell_ok=");
        print_u64(shell_ok as u64);
        veltrix_uart::print(" leak_ok=");
        print_u64(leak_ok as u64);
        veltrix_uart::print(" pmm_start=");
        print_u64(pmm_start as u64);
        veltrix_uart::print(" pmm_end=");
        print_u64(pmm_end as u64);
        veltrix_uart::print("\r\n");
        false
    }
    }
}

#[cfg(not(feature = "interactive"))]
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
