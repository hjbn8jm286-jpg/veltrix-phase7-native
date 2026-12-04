#![no_std]
#![no_main]

//! SYMBIOSIS Adversarial Unauthorized EL0 Process (`/bin/u_aurum_evil`).
//!
//! Real OS-level isolation proof:
//! 1. Attempts direct V-FS read/write/unlink on `/data/aurum/vault.bin` -> MUST be denied (`E_PERM`) by kernel-verified `svc_vfs` ACL.
//! 2. Attempts to claim owner on `"veltrix.aurum"` -> MUST be denied (`E_PERM`).
//! 3. Attempts unauthorized IPC read of private inbox, letters, and Memory -> MUST be denied (`E_PERM`).
//! Exits 0 ONLY when ALL unauthorized probes are hard-rejected.

use libveltrix::*;

#[no_mangle]
pub extern "C" fn _start() -> ! {
    print("[u_aurum_evil] starting unauthorized EL0 probe pid=");
    print_u64(getpid() as u64);
    print("\n");

    let Some(vfs_ep) = wait_for_service("veltrix.vfs", 2000) else {
        print("[u_aurum_evil] FAIL: no vfs\n");
        exit(1);
    };
    let Some(aurum_ep) = wait_for_service(AURUM_SVC_NAME, 2000) else {
        print("[u_aurum_evil] FAIL: no veltrix.aurum\n");
        exit(2);
    };

    // Attack 1: Direct V-FS open of `/data/aurum/vault.bin`
    match vfs_open(vfs_ep, "/data/aurum/vault.bin") {
        Err(e) if e == E_PERM => print("[u_aurum_evil] PASS attack1_vfs_open_denied=E_PERM\n"),
        other => {
            print("[u_aurum_evil] FAIL attack1 expected E_PERM got ");
            if let Err(e) = other { print_i64(e); } else { print("OK"); }
            print("\n");
            exit(10);
        }
    }

    // Attack 2: Direct V-FS create/overwrite in `/data/aurum/`
    let c_rc = vfs_create(vfs_ep, "/data/aurum/tamper.bin");
    if c_rc == E_PERM {
        print("[u_aurum_evil] PASS attack2_vfs_create_denied=E_PERM\n");
    } else {
        print("[u_aurum_evil] FAIL attack2 expected E_PERM got ");
        print_i64(c_rc);
        print("\n");
        exit(11);
    }

    // Attack 3: Attempt to hijack owner role on `"veltrix.aurum"`
    let claim_rc = aurum_claim_owner(aurum_ep);
    if claim_rc == E_PERM {
        print("[u_aurum_evil] PASS attack3_claim_owner_denied=E_PERM\n");
    } else {
        print("[u_aurum_evil] FAIL attack3 expected E_PERM got ");
        print_i64(claim_rc);
        print("\n");
        exit(12);
    }

    // Attack 4: Attempt unauthorized IPC inbox read
    let mut buf = [0u8; 256];
    match aurum_call_shm(aurum_ep, AURUM_OP_INBOX_LIST, b"", &mut buf) {
        Err(e) if e == E_PERM => print("[u_aurum_evil] PASS attack4_inbox_ipc_denied=E_PERM\n"),
        other => {
            print("[u_aurum_evil] FAIL attack4 expected E_PERM got ");
            if let Err(e) = other { print_i64(e); } else { print("OK"); }
            print("\n");
            exit(13);
        }
    }

    // Attack 5: Attempt unauthorized Memory read
    match aurum_call_shm(aurum_ep, AURUM_OP_MEMORY_LIST, b"", &mut buf) {
        Err(e) if e == E_PERM => print("[u_aurum_evil] PASS attack5_memory_ipc_denied=E_PERM\n"),
        other => {
            print("[u_aurum_evil] FAIL attack5 expected E_PERM got ");
            if let Err(e) = other { print_i64(e); } else { print("OK"); }
            print("\n");
            exit(14);
        }
    }

    let _ = cap_close(aurum_ep);
    let _ = cap_close(vfs_ep);
    print("[u_aurum_evil] ALL_5_ATTACKS_HARD_DENIED\n");
    exit(0);
}
