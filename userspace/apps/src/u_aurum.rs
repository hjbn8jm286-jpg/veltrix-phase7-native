#![no_std]
#![no_main]

//! SYMBIOSIS Native EL0 AURUM IV CLI Launcher (`/bin/u_aurum`).
//! Demonstrates standalone EL0 execution querying the live `"veltrix.aurum"` system service
//! and exiting cleanly with zero leaked handles.

use libveltrix::*;

#[no_mangle]
pub extern "C" fn _start() -> ! {
    print("[u_aurum] AURUM IV Native EL0 CLI pid=");
    print_u64(getpid() as u64);
    print("\n");

    let Some(ep) = wait_for_service(AURUM_SVC_NAME, 2000) else {
        print("[u_aurum] ERROR: veltrix.aurum service offline\n");
        exit(1);
    };

    match aurum_status(ep) {
        Ok(st) => {
            print("[u_aurum] status initialized=");
            print_u64(st.initialized as u64);
            print(" bound=");
            print_u64(st.bound as u64);
            print(" msgs=");
            print_u64(st.msg_count as u64);
            print(" letters=");
            print_u64(st.letter_count as u64);
            print(" memories=");
            print_u64(st.memory_count as u64);
            print(" vault_writes=");
            print_u64(st.vault_persisted as u64);
            print(" auth_denies=");
            print_u64(st.auth_denies as u64);
            print("\n");
        }
        Err(e) => {
            print("[u_aurum] ERROR status rc=");
            print_i64(e);
            print("\n");
            let _ = cap_close(ep);
            exit(2);
        }
    }

    let _ = cap_close(ep);
    print("[u_aurum] CLEAN_EXIT_OK\n");
    exit(0);
}
