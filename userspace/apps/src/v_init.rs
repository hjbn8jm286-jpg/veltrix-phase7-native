#![no_std]
#![no_main]

//! Foundation F03 & F04 — Isolated Userspace Init & V-Loader Supervisor (`"veltrix.init"`).
//! - Waits for `"veltrix.vfs"` (boot dependency order).
//! - Loads external ELF64 services directly from `/bin/...` on the VirtIO boot disk via V-SHM.
//! - Monitors managed service exits/crashes via `SYS_PROC_WAIT` (non-blocking) with
//!   strict bounded restart policy (`MAX_RESTARTS = 3`) to prevent restart storms & exhaustion.
//! - Exposes IPC `INIT_OP_RUN_ELF` so V-Shell and clients can load & run external ELF64 apps.

use libveltrix::*;

const MAX_MANAGED: usize = 8;
const MAX_RESTARTS: u32 = 3;

#[derive(Clone, Copy, PartialEq, Eq)]
enum SvcState {
    Empty,
    Running,
    RestartCapped,
    LoadFailed,
}

#[derive(Clone, Copy)]
struct ManagedSvc {
    name: [u8; 24],
    name_len: usize,
    path: [u8; 32],
    path_len: usize,
    grants: u64,
    pid: u32,
    restarts: u32,
    state: SvcState,
}

impl ManagedSvc {
    const fn empty() -> Self {
        Self {
            name: [0; 24],
            name_len: 0,
            path: [0; 32],
            path_len: 0,
            grants: 0,
            pid: 0,
            restarts: 0,
            state: SvcState::Empty,
        }
    }

    fn set(&mut self, name: &str, path: &str, grants: u64) {
        *self = Self::empty();
        let nb = name.as_bytes();
        let nl = nb.len().min(23);
        self.name[..nl].copy_from_slice(&nb[..nl]);
        self.name_len = nl;

        let pb = path.as_bytes();
        let pl = pb.len().min(31);
        self.path[..pl].copy_from_slice(&pb[..pl]);
        self.path_len = pl;
        self.grants = grants;
    }

    fn name_str(&self) -> &str {
        core::str::from_utf8(&self.name[..self.name_len]).unwrap_or("?")
    }
}

struct InitState {
    proc_auth: u32,
    vfs_ep: u32,
    svcs: [ManagedSvc; MAX_MANAGED],
    total_spawned: u32,
    total_restarts: u32,
    restart_capped_cnt: u32,
}

impl InitState {
    const fn new() -> Self {
        Self {
            proc_auth: 0,
            vfs_ep: 0,
            svcs: [ManagedSvc::empty(); MAX_MANAGED],
            total_spawned: 0,
            total_restarts: 0,
            restart_capped_cnt: 0,
        }
    }

    /// F03 V-Loader: Read external ELF64 from V-FS into a V-SHM object and spawn via kernel validator.
    fn load_and_spawn(&mut self, name: &str, path: &str, grants: u64) -> Result<u32, i64> {
        let (fd, size, _flags) = vfs_open(self.vfs_ep, path)?;
        if size == 0 || size > 640 * 1024 {
            let _ = vfs_close(self.vfs_ep, fd);
            return Err(E_INVAL);
        }
        let shm = shm_create(size as usize);
        if shm < 0 {
            let _ = vfs_close(self.vfs_ep, fd);
            return Err(shm);
        }
        let shm_cap = shm as u32;
        let read_res = vfs_read_shm(self.vfs_ep, fd, size, shm_cap);
        let _ = vfs_close(self.vfs_ep, fd);
        let got = match read_res {
            Ok(n) if n == size => n,
            Ok(_) => {
                let _ = cap_close(shm_cap);
                return Err(E_IO);
            }
            Err(e) => {
                let _ = cap_close(shm_cap);
                return Err(e);
            }
        };

        let pid = proc_spawn_shm(self.proc_auth, name, shm_cap, got as usize, grants);
        let _ = cap_close(shm_cap);
        if pid < 0 {
            return Err(pid);
        }
        self.total_spawned += 1;
        Ok(pid as u32)
    }

    fn start_service(&mut self, slot: usize) {
        let name_copy = self.svcs[slot].name;
        let nlen = self.svcs[slot].name_len;
        let path_copy = self.svcs[slot].path;
        let plen = self.svcs[slot].path_len;
        let grants = self.svcs[slot].grants;
        let name = core::str::from_utf8(&name_copy[..nlen]).unwrap_or("svc");
        let path = core::str::from_utf8(&path_copy[..plen]).unwrap_or("");
        match self.load_and_spawn(name, path, grants) {
            Ok(pid) => {
                self.svcs[slot].pid = pid;
                self.svcs[slot].state = SvcState::Running;
                print("[v_init] started ");
                print(name);
                print(" from ");
                print(path);
                print(" pid=");
                print_u64(pid as u64);
                print("\n");
            }
            Err(e) => {
                self.svcs[slot].state = SvcState::LoadFailed;
                print("[v_init] FAIL load ");
                print(path);
                print(" err=");
                print_i64(e);
                print("\n");
            }
        }
    }

    /// Check all managed services and perform bounded restarts if any crashed/exited.
    fn supervise_once(&mut self) {
        for i in 0..MAX_MANAGED {
            if self.svcs[i].state != SvcState::Running {
                continue;
            }
            let pid = self.svcs[i].pid;
            let res = proc_wait(self.proc_auth, pid, true);
            if res == E_AGAIN {
                continue; // Still alive
            }
            // Service exited or faulted!
            let faulted = if res >= 0 { ((res as u64) >> 32) != 0 } else { true };
            if self.svcs[i].restarts < MAX_RESTARTS {
                self.svcs[i].restarts += 1;
                self.total_restarts += 1;
                print("[v_init] restarting ");
                print(self.svcs[i].name_str());
                print(" faulted=");
                print_u64(faulted as u64);
                print(" attempt=");
                print_u64(self.svcs[i].restarts as u64);
                print("/");
                print_u64(MAX_RESTARTS as u64);
                print("\n");
                self.start_service(i);
            } else {
                self.svcs[i].state = SvcState::RestartCapped;
                self.restart_capped_cnt += 1;
                print("[v_init] RESTART_CAPPED ");
                print(self.svcs[i].name_str());
                print(" (limit=");
                print_u64(MAX_RESTARTS as u64);
                print(" reached — halting restart loop)\n");
            }
        }
    }
}

fn wr_u32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn find_proc_auth_cap() -> u32 {
    // Kernel grants ProcAuthority as handle 2 (after ServiceAuthority handle 1).
    // Probe handles 1..8 with proc_wait(h, 99999, true) -> E_NOTFOUND indicates valid ProcAuthority!
    for h in 1..10u32 {
        let rc = proc_wait(h, 99999, true);
        if rc == E_NOTFOUND {
            return h;
        }
    }
    2
}

#[no_mangle]
pub extern "C" fn _start() -> ! {
    print("[v_init] starting pid=");
    print_u64(getpid() as u64);
    print("\n");

    let proc_auth = find_proc_auth_cap();
    let Some(vfs_ep) = wait_for_service("veltrix.vfs", 3000) else {
        print("[v_init] FATAL: veltrix.vfs not available\n");
        exit(1);
    };

    let ep = ep_create();
    if ep < 0 || svc_register("veltrix.init", ep as u32) != E_OK {
        print("[v_init] FATAL: failed to register veltrix.init\n");
        exit(2);
    }
    let ep_cap = ep as u32;

    let mut st = InitState::new();
    st.proc_auth = proc_auth;
    st.vfs_ep = vfs_ep;

    // Start core external system services in dependency order from VirtIO boot disk!
    st.svcs[0].set(
        "svc_kv",
        "/bin/svc_kv",
        SPAWN_GRANT_SVC_REGISTER | SPAWN_GRANT_SVC_LOOKUP,
    );
    st.svcs[1].set(
        "svc_echo",
        "/bin/svc_echo",
        SPAWN_GRANT_SVC_REGISTER | SPAWN_GRANT_SVC_LOOKUP,
    );
    st.svcs[2].set(
        "svc_vmail",
        "/bin/svc_vmail",
        SPAWN_GRANT_SVC_REGISTER | SPAWN_GRANT_SVC_LOOKUP,
    );
    st.start_service(0);
    st.start_service(1);
    st.start_service(2);

    // Wait for kv, echo & vmail to register before announcing init online
    let _ = wait_for_service("veltrix.kv", 2000).map(|c| cap_close(c));
    let _ = wait_for_service("veltrix.echo", 2000).map(|c| cap_close(c));
    let _ = wait_for_service("veltrix.vmail", 2000).map(|c| cap_close(c));

    // Also launch bounded-restart test target `/bin/u_ext_crash` (crashes -> restarts 3x -> capped!)
    st.svcs[3].set("svc_crash_demo", "/bin/u_ext_crash", 0);
    st.start_service(3);

    // Run supervision loop briefly until svc_crash_demo hits restart cap (fast: ~150ms)
    for _ in 0..80 {
        st.supervise_once();
        if st.svcs[3].state == SvcState::RestartCapped {
            break;
        }
        sleep_ms(10);
    }

    st.svcs[4].set(
        "svc_vlens_entity",
        "/bin/svc_vlens_entity",
        SPAWN_GRANT_SVC_REGISTER | SPAWN_GRANT_SVC_LOOKUP,
    );
    st.start_service(4);
    let _ = wait_for_service("veltrix.vlens.entity", 2000).map(|c| cap_close(c));

    st.svcs[5].set(
        "svc_federation",
        "/bin/svc_federation",
        SPAWN_GRANT_SVC_REGISTER | SPAWN_GRANT_SVC_LOOKUP,
    );
    st.start_service(5);
    let _ = wait_for_service("veltrix.federation", 2000).map(|c| cap_close(c));

    st.svcs[6].set(
        "svc_aurum",
        "/bin/svc_aurum",
        SPAWN_GRANT_SVC_REGISTER | SPAWN_GRANT_SVC_LOOKUP,
    );
    st.start_service(6);
    let _ = wait_for_service("veltrix.aurum", 2000).map(|c| cap_close(c));

    print("[v_init] online (external services booted, restart policy active)\n");

    loop {
        st.supervise_once();
        let mut req = IpcMsg::empty();
        let rcap = ipc_recv(ep_cap, &mut req);
        if rcap < 0 {
            exit(3);
        }
        st.supervise_once();
        let mut rep = IpcMsg::empty();
        match req.tag {
            INIT_OP_PING => {
                rep = IpcMsg::from_bytes(0, b"INIT_OK");
            }
            INIT_OP_STATUS => {
                let mut active = 0u32;
                for i in 0..MAX_MANAGED {
                    if st.svcs[i].state == SvcState::Running {
                        active += 1;
                    }
                }
                rep.tag = 0;
                wr_u32(&mut rep.data, 0, st.total_spawned);
                wr_u32(&mut rep.data, 4, st.total_restarts);
                wr_u32(&mut rep.data, 8, active);
                wr_u32(&mut rep.data, 12, st.restart_capped_cnt);
                rep.len = 16;
            }
            INIT_OP_RUN_ELF => {
                let path = core::str::from_utf8(req.as_bytes()).unwrap_or("");
                let name = path.rsplit('/').next().unwrap_or("ext");
                let grants = SPAWN_GRANT_SVC_LOOKUP | SPAWN_GRANT_CONSOLE;
                match st.load_and_spawn(name, path, grants) {
                    Ok(child_pid) => {
                        let w = proc_wait(st.proc_auth, child_pid, false);
                        if w >= 0 {
                            let exit_code = (w as u32) as i32;
                            let faulted = ((w as u64) >> 32) as u32;
                            rep.tag = 0;
                            wr_u32(&mut rep.data, 0, child_pid);
                            wr_u32(&mut rep.data, 4, exit_code as u32);
                            wr_u32(&mut rep.data, 8, faulted);
                            rep.len = 12;
                        } else {
                            rep.tag = w as u64;
                        }
                    }
                    Err(e) => {
                        rep.tag = e as u64;
                    }
                }
            }
            INIT_OP_SPAWN_ELF => {
                let path = core::str::from_utf8(req.as_bytes()).unwrap_or("");
                let name = path.rsplit('/').next().unwrap_or("ext");
                let grants = SPAWN_GRANT_SVC_LOOKUP | SPAWN_GRANT_CONSOLE;
                match st.load_and_spawn(name, path, grants) {
                    Ok(child_pid) => {
                        rep.tag = 0;
                        wr_u32(&mut rep.data, 0, child_pid);
                        rep.len = 4;
                    }
                    Err(e) => {
                        rep.tag = e as u64;
                    }
                }
            }
            INIT_OP_WAIT_CHILD => {
                if req.len < 4 {
                    rep.tag = E_INVAL as u64;
                } else {
                    let child_pid = u32::from_le_bytes([req.data[0], req.data[1], req.data[2], req.data[3]]);
                    let w = proc_wait(st.proc_auth, child_pid, false);
                    if w >= 0 {
                        let exit_code = (w as u32) as i32;
                        let faulted = ((w as u64) >> 32) as u32;
                        rep.tag = 0;
                        wr_u32(&mut rep.data, 0, child_pid);
                        wr_u32(&mut rep.data, 4, exit_code as u32);
                        wr_u32(&mut rep.data, 8, faulted);
                        rep.len = 12;
                    } else {
                        rep.tag = w as u64;
                    }
                }
            }
            INIT_OP_SVC_STATE => {
                let slot = u32::from_le_bytes([
                    req.data[0],
                    req.data[1],
                    req.data[2],
                    req.data[3],
                ]) as usize;
                if slot >= MAX_MANAGED || st.svcs[slot].state == SvcState::Empty {
                    rep.tag = E_NOTFOUND as u64;
                } else {
                    let s = &st.svcs[slot];
                    let sc = match s.state {
                        SvcState::Empty => 0u32,
                        SvcState::Running => 1,
                        SvcState::RestartCapped => 2,
                        SvcState::LoadFailed => 3,
                    };
                    rep.tag = 0;
                    wr_u32(&mut rep.data, 0, s.pid);
                    wr_u32(&mut rep.data, 4, s.restarts);
                    wr_u32(&mut rep.data, 8, sc);
                    let nl = s.name_len.min(24);
                    rep.data[12..12 + nl].copy_from_slice(&s.name[..nl]);
                    rep.len = (12 + nl) as u32;
                }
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
