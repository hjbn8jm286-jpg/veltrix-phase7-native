#![no_std]
#![no_main]

//! Network Foundation checks that run inside one EL0 process:
//! CSPRNG, UDP datagram sizes up to the real 1472-byte limit, stale handles,
//! TCP loopback, per-process socket quota, and dead-pid reclaim.

use libveltrix::*;

static mut BUF: [u8; 1600] = [0; 1600];

fn fail(step: &str, code: i64) -> ! {
    print("[net:nf] FAIL ");
    print(step);
    print(" code=");
    print_i64(code);
    print("\n");
    exit(1);
}

fn fill(len: usize) {
    unsafe {
        for i in 0..len {
            BUF[i] = (i as u8).wrapping_mul(17).wrapping_add(3);
        }
    }
}

fn buf_ptr() -> *mut u8 {
    core::ptr::addr_of_mut!(BUF).cast::<u8>()
}

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let Some(ep) = wait_for_service("veltrix.net", 2000) else {
        fail("lookup", E_NOTFOUND);
    };

    let mut a = [0u8; 8];
    let mut b = [0u8; 8];
    if getrandom(&mut a) != 8 || getrandom(&mut b) != 8 {
        fail("rng", E_NOTFOUND);
    }
    if a == [0; 8] || a == b {
        fail("rng_distinct", E_IO);
    }
    print("[net:nf] PASS rng\n");

    let caps = match net_caps(ep) {
        Ok(c) => c,
        Err(e) => fail("caps", e),
    };
    if caps.udp_max_dgram != 1472 || caps.tcp_mss != 1440 {
        fail("caps_mtu", caps.udp_max_dgram as i64);
    }
    print("[net:nf] PASS caps\n");

    let shm = shm_create(4096);
    if shm <= 0 {
        fail("shm_create", shm);
    }
    let shm = shm as u32;
    let va = shm_map(shm, 0, SHM_MAP_READ | SHM_MAP_WRITE);
    if va <= 0 {
        fail("shm_map", va);
    }
    let va = va as usize;

    let sock = match net_sock_create(ep, NET_PROTO_UDP) {
        Ok(h) => h,
        Err(e) => fail("udp_create", e),
    };
    if let Err(e) = net_sock_bind(ep, sock, [0, 0, 0, 0], 7201) {
        fail("udp_bind", e);
    }
    for len in [128usize, 512, 1024, 1472] {
        fill(len);
        unsafe {
            core::ptr::copy_nonoverlapping(buf_ptr(), va as *mut u8, len);
        }
        match net_udp_send_shm(ep, sock, [127, 0, 0, 1], 7201, shm, 0, len as u32) {
            Ok(n) if n == len as u32 => {}
            Ok(n) => fail("udp_send_len", n as i64),
            Err(e) => fail("udp_send", e),
        }
        unsafe {
            core::ptr::write_bytes(va as *mut u8, 0, len);
        }
        match net_udp_recv_shm(ep, sock, shm, 0, len as u32, 1000) {
            Ok((ip, port, n, orig)) if ip == [127, 0, 0, 1] && port == 7201 && n == len as u32 && orig == len as u32 => {}
            Ok((_, _, n, _)) => fail("udp_recv_len", n as i64),
            Err(e) => fail("udp_recv", e),
        }
        let mut ok = true;
        unsafe {
            for i in 0..len {
                if *((va as *const u8).add(i)) != (i as u8).wrapping_mul(17).wrapping_add(3) {
                    ok = false;
                    break;
                }
            }
        }
        if !ok {
            fail("udp_bytes", len as i64);
        }
    }
    match net_udp_send_shm(ep, sock, [127, 0, 0, 1], 7201, shm, 0, 1473) {
        Err(E_OVERFLOW) => {}
        Ok(n) => fail("udp_over_mtu", n as i64),
        Err(e) => fail("udp_over_mtu", e),
    }
    print("[net:nf] PASS udp_mtu\n");

    if net_sock_close(ep, sock) != E_OK {
        fail("udp_close", E_IO);
    }
    match net_sock_bind(ep, sock, [0, 0, 0, 0], 7202) {
        Err(E_BADCAP) => {}
        Ok(_) => fail("stale_handle", E_OK),
        Err(e) => fail("stale_handle", e),
    }
    print("[net:nf] PASS stale_handle\n");

    let listener = match net_sock_create(ep, NET_PROTO_TCP) {
        Ok(h) => h,
        Err(e) => fail("tcp_listen_create", e),
    };
    if let Err(e) = net_sock_bind(ep, listener, [0, 0, 0, 0], 7301) {
        fail("tcp_bind", e);
    }
    if net_tcp_listen(ep, listener, 1) != E_OK {
        fail("tcp_listen", E_IO);
    }
    let client = match net_sock_create(ep, NET_PROTO_TCP) {
        Ok(h) => h,
        Err(e) => fail("tcp_conn_create", e),
    };
    if net_tcp_connect(ep, client, [127, 0, 0, 1], 7301, 2000) != E_OK {
        fail("tcp_connect", E_IO);
    }
    let (accepted, ip, port) = match net_tcp_accept(ep, listener, 2000) {
        Ok(v) => v,
        Err(e) => fail("tcp_accept", e),
    };
    if ip != [127, 0, 0, 1] || port == 0 {
        fail("tcp_peer", port as i64);
    }
    let msg = b"tcp-loop-ok";
    unsafe {
        core::ptr::copy_nonoverlapping(msg.as_ptr(), va as *mut u8, msg.len());
    }
    match net_tcp_send_shm(ep, client, shm, 0, msg.len() as u32, 1000) {
        Ok(n) if n == msg.len() as u32 => {}
        Ok(n) => fail("tcp_send", n as i64),
        Err(e) => fail("tcp_send", e),
    }
    unsafe {
        core::ptr::write_bytes(va as *mut u8, 0, msg.len());
    }
    match net_tcp_recv_shm(ep, accepted, shm, 0, 64, 1000) {
        Ok(n) if n == msg.len() as u32 => {}
        Ok(n) => fail("tcp_recv", n as i64),
        Err(e) => fail("tcp_recv", e),
    }
    let mut got = [0u8; 11];
    unsafe {
        core::ptr::copy_nonoverlapping(va as *const u8, got.as_mut_ptr(), 11);
    }
    if &got != msg {
        fail("tcp_bytes", E_IO);
    }
    let _ = net_sock_close(ep, client);
    let _ = net_sock_close(ep, accepted);
    let _ = net_sock_close(ep, listener);
    if net_tcp_listen(ep, listener, 1) != E_BADCAP {
        fail("tcp_stale_handle", E_IO);
    }
    print("[net:nf] PASS tcp_loopback\n");

    let mut handles = [0u64; 4];
    for i in 0..4 {
        match net_sock_create(ep, NET_PROTO_UDP) {
            Ok(h) => handles[i] = h,
            Err(e) => fail("quota_create", e),
        }
    }
    match net_sock_create(ep, NET_PROTO_UDP) {
        Err(E_NOSPC) => {}
        Ok(_) => fail("quota", E_OK),
        Err(e) => fail("quota", e),
    }
    for h in handles {
        let _ = net_sock_close(ep, h);
    }
    print("[net:nf] PASS quota\n");

    match net_daemon_stats(ep) {
        Ok(st) if st.dead_pid_reclaims >= 2 && st.active_waiters == 0 => {}
        Ok(st) => fail("reclaim", st.dead_pid_reclaims as i64),
        Err(e) => fail("reclaim", e),
    }
    print("[net:nf] PASS reclaim\n");
    match net_nic_reset(ep) {
        Ok((_, link)) if link == 1 => print("[net:nf] PASS nic_reset\n"),
        Ok((_, link)) => fail("nic_reset", link as i64),
        Err(e) => fail("nic_reset", e),
    }
    if let Err(e) = net_ping_ip(ep, [10, 0, 2, 2], 77) {
        fail("nic_reset_ping", e);
    }
    let rsock = match net_sock_create(ep, NET_PROTO_UDP) {
        Ok(h) => h,
        Err(e) => fail("reset_udp_create", e),
    };
    if let Err(e) = net_sock_bind(ep, rsock, [0, 0, 0, 0], 7205) {
        fail("reset_udp_bind", e);
    }
    let rmsg = b"after-nic-reset";
    unsafe {
        core::ptr::copy_nonoverlapping(rmsg.as_ptr(), va as *mut u8, rmsg.len());
    }
    match net_udp_send_shm(ep, rsock, [127, 0, 0, 1], 7205, shm, 0, rmsg.len() as u32) {
        Ok(n) if n == rmsg.len() as u32 => {}
        Ok(n) => fail("reset_udp_send", n as i64),
        Err(e) => fail("reset_udp_send", e),
    }
    match net_udp_recv_shm(ep, rsock, shm, 0, 64, 1000) {
        Ok((_, _, n, _)) if n == rmsg.len() as u32 => {}
        Ok((_, _, n, _)) => fail("reset_udp_recv", n as i64),
        Err(e) => fail("reset_udp_recv", e),
    }
    let _ = net_sock_close(ep, rsock);
    print("[net:nf] PASS nic_reset_recovery\n");

    // ---- Task 2: V-SHM permissions, bounds, overflow, truncation & lifecycle ----
    let vshm = shm_create(4096);
    if vshm <= 0 {
        fail("vshm_create", vshm);
    }
    let vshm = vshm as u32;
    let vva = shm_map(vshm, 0, SHM_MAP_READ | SHM_MAP_WRITE);
    if vva <= 0 {
        fail("vshm_map", vva);
    }
    let vva = vva as usize;
    let ro = cap_derive(vshm, RIGHT_SHM_READ | RIGHT_GRANT);
    if ro <= 0 {
        fail("vshm_derive_ro", ro);
    }
    let ro = ro as u32;

    let vsock = match net_sock_create(ep, NET_PROTO_UDP) {
        Ok(h) => h,
        Err(e) => fail("vshm_udp_create", e),
    };
    if let Err(e) = net_sock_bind(ep, vsock, [0, 0, 0, 0], 7206) {
        fail("vshm_udp_bind", e);
    }

    // 1) Read-only cap allowed on send, denied (E_PERM) on recv
    unsafe {
        core::ptr::write_bytes(vva as *mut u8, 0x5a, 600);
    }
    match net_udp_send_shm(ep, vsock, [127, 0, 0, 1], 7206, ro, 0, 512) {
        Ok(512) => {}
        Ok(n) => fail("vshm_ro_send_len", n as i64),
        Err(e) => fail("vshm_ro_send", e),
    }
    match net_udp_recv_shm(ep, vsock, ro, 0, 512, 500) {
        Err(E_PERM) => {}
        Ok(_) => fail("vshm_ro_recv_allowed", E_OK),
        Err(e) => fail("vshm_ro_recv", e),
    }
    // 2) Non-grantable cap (ep) -> E_PERM; grantable non-SHM cap (ep_create) -> E_BADCAP
    match net_udp_send_shm(ep, vsock, [127, 0, 0, 1], 7206, ep, 0, 64) {
        Err(E_PERM) => {}
        Ok(_) => fail("vshm_nogrant_send", E_OK),
        Err(e) => fail("vshm_nogrant_send", e),
    }
    let dummy_ep = ep_create();
    if dummy_ep <= 0 {
        fail("vshm_dummy_ep", dummy_ep);
    }
    let dummy_ep = dummy_ep as u32;
    match net_udp_send_shm(ep, vsock, [127, 0, 0, 1], 7206, dummy_ep, 0, 64) {
        Err(E_BADCAP) => {}
        Ok(_) => fail("vshm_nonshm_send", E_OK),
        Err(e) => fail("vshm_nonshm_send", e),
    }
    match net_udp_recv_shm(ep, vsock, dummy_ep, 0, 64, 200) {
        Err(E_BADCAP) => {}
        Ok(_) => fail("vshm_nonshm_recv", E_OK),
        Err(e) => fail("vshm_nonshm_recv", e),
    }
    let _ = cap_close(dummy_ep);
    // 3) OOB, wraparound overflow, and zero length -> E_INVAL
    for (off, len) in [(0u32, 0u32), (4000, 128), (u32::MAX - 8, 16)] {
        match net_udp_send_shm(ep, vsock, [127, 0, 0, 1], 7206, vshm, off, len) {
            Err(E_INVAL) => {}
            Ok(_) => fail("vshm_oob_send", off as i64),
            Err(e) => fail("vshm_oob_send", e),
        }
        match net_udp_recv_shm(ep, vsock, vshm, off, len, 200) {
            Err(E_INVAL) => {}
            Ok(_) => fail("vshm_oob_recv", off as i64),
            Err(e) => fail("vshm_oob_recv", e),
        }
    }
    // 4) Non-zero offset + truncation check + canary guards (ensure packet wasn't lost by rejected RO recv!)
    unsafe {
        *((vva as *mut u8).add(255)) = 0xa5;
        *((vva as *mut u8).add(256 + 128)) = 0xa5;
        core::ptr::write_bytes((vva as *mut u8).add(256), 0, 128);
    }
    match net_udp_recv_shm(ep, vsock, vshm, 256, 128, 1000) {
        Ok((_, _, n, orig)) if n == 128 && orig == 512 => {}
        Ok((_, _, n, orig)) => fail("vshm_trunc", ((n << 16) | orig) as i64),
        Err(e) => fail("vshm_trunc", e),
    }
    unsafe {
        if *((vva as *const u8).add(255)) != 0xa5 || *((vva as *const u8).add(256 + 128)) != 0xa5 {
            fail("vshm_canary_corrupt", E_IO);
        }
        for i in 0..128 {
            if *((vva as *const u8).add(256 + i)) != 0x5a {
                fail("vshm_trunc_data", i as i64);
            }
        }
    }
    // 5) UDP queue-full drop safety (depth=4; 5th packet dropped cleanly)
    for k in 0..5u8 {
        unsafe {
            *((vva as *mut u8).add(0)) = k;
        }
        let _ = net_udp_send_shm(ep, vsock, [127, 0, 0, 1], 7206, vshm, 0, 64);
    }
    for k in 0..4u8 {
        match net_udp_recv_shm(ep, vsock, vshm, 512, 64, 500) {
            Ok((_, _, 64, 64)) => {
                let got = unsafe { *((vva as *const u8).add(512)) };
                if got != k {
                    fail("vshm_udp_q_order", got as i64);
                }
            }
            Ok((_, _, n, _)) => fail("vshm_udp_q_len", n as i64),
            Err(e) => fail("vshm_udp_q_recv", e),
        }
    }
    match net_udp_recv_shm(ep, vsock, vshm, 512, 64, 150) {
        Err(E_TIMEOUT) => {}
        Ok(_) => fail("vshm_udp_q_5th", E_OK),
        Err(e) => fail("vshm_udp_q_5th", e),
    }
    let _ = net_sock_close(ep, vsock);
    let _ = cap_close(ro);
    let _ = shm_unmap(vva);
    let _ = cap_close(vshm);
    print("[net:nf] PASS vshm_perm_bounds\n");

    // 6) Large 12 KiB (12288B) TCP stream over V-SHM + TCP RO/OOB guards
    const BIG_LEN: usize = 12288;
    let big_tx = shm_create(16384);
    let big_rx = shm_create(16384);
    if big_tx <= 0 || big_rx <= 0 {
        fail("vshm_big_create", big_tx.min(big_rx));
    }
    let big_tx = big_tx as u32;
    let big_rx = big_rx as u32;
    let tx_va = shm_map(big_tx, 0, SHM_MAP_READ | SHM_MAP_WRITE);
    let rx_va = shm_map(big_rx, 0, SHM_MAP_READ | SHM_MAP_WRITE);
    if tx_va <= 0 || rx_va <= 0 {
        fail("vshm_big_map", tx_va.min(rx_va));
    }
    let tx_va = tx_va as usize;
    let rx_va = rx_va as usize;
    let big_ro = cap_derive(big_rx, RIGHT_SHM_READ | RIGHT_GRANT);
    if big_ro <= 0 {
        fail("vshm_big_ro", big_ro);
    }
    let big_ro = big_ro as u32;

    let tl = net_sock_create(ep, NET_PROTO_TCP).unwrap_or_else(|e| fail("big_tl", e));
    if let Err(e) = net_sock_bind(ep, tl, [0, 0, 0, 0], 7310) {
        fail("big_bind", e);
    }
    if net_tcp_listen(ep, tl, 1) != E_OK {
        fail("big_listen", E_IO);
    }
    let tc = net_sock_create(ep, NET_PROTO_TCP).unwrap_or_else(|e| fail("big_tc", e));
    if net_tcp_connect(ep, tc, [127, 0, 0, 1], 7310, 2000) != E_OK {
        fail("big_conn", E_IO);
    }
    let (ta, _, _) = net_tcp_accept(ep, tl, 2000).unwrap_or_else(|e| fail("big_acc", e));

    // TCP RO recv -> E_PERM, OOB send/recv -> E_INVAL
    match net_tcp_recv_shm(ep, ta, big_ro, 0, 4096, 200) {
        Err(E_PERM) => {}
        Ok(_) => fail("tcp_ro_recv", E_OK),
        Err(e) => fail("tcp_ro_recv", e),
    }
    match net_tcp_send_shm(ep, tc, big_tx, 16300, 128, 200) {
        Err(E_INVAL) => {}
        Ok(_) => fail("tcp_oob_send", E_OK),
        Err(e) => fail("tcp_oob_send", e),
    }
    match net_tcp_recv_shm(ep, ta, big_rx, 0, (NET_SHM_MAX_TRANSFER + 1) as u32, 200) {
        Err(E_INVAL) => {}
        Ok(_) => fail("tcp_overmax_recv", E_OK),
        Err(e) => fail("tcp_overmax_recv", e),
    }

    unsafe {
        for i in 0..BIG_LEN {
            *((tx_va as *mut u8).add(512 + i)) = ((i.wrapping_mul(31)) ^ (i >> 5)) as u8;
        }
        *((rx_va as *mut u8).add(255)) = 0x5c;
        *((rx_va as *mut u8).add(256 + BIG_LEN)) = 0x5c;
    }
    let mut sent = 0usize;
    let mut recvd = 0usize;
    let mut iter = 0usize;
    while (sent < BIG_LEN || recvd < BIG_LEN) && iter < 64 {
        iter += 1;
        if sent < BIG_LEN {
            match net_tcp_send_shm(ep, tc, big_tx, (512 + sent) as u32, (BIG_LEN - sent) as u32, 500) {
                Ok(n) => sent += n as usize,
                Err(E_AGAIN) => {}
                Err(e) => fail("big_send", e),
            }
        }
        if recvd < BIG_LEN {
            match net_tcp_recv_shm(ep, ta, big_rx, (256 + recvd) as u32, (BIG_LEN - recvd) as u32, 500) {
                Ok(n) if n > 0 => recvd += n as usize,
                Ok(_) => fail("big_eof", E_IO),
                Err(E_TIMEOUT) => {}
                Err(e) => fail("big_recv", e),
            }
        }
    }
    if sent != BIG_LEN || recvd != BIG_LEN {
        fail("big_total", ((sent << 16) | recvd) as i64);
    }
    unsafe {
        if *((rx_va as *const u8).add(255)) != 0x5c || *((rx_va as *const u8).add(256 + BIG_LEN)) != 0x5c {
            fail("big_canary", E_IO);
        }
        for i in 0..BIG_LEN {
            let want = ((i.wrapping_mul(31)) ^ (i >> 5)) as u8;
            let got = *((rx_va as *const u8).add(256 + i));
            if got != want {
                fail("big_verify", i as i64);
            }
        }
    }
    let _ = net_sock_close(ep, tc);
    let _ = net_sock_close(ep, ta);
    let _ = net_sock_close(ep, tl);
    let _ = cap_close(big_ro);
    let _ = shm_unmap(tx_va);
    let _ = shm_unmap(rx_va);
    let _ = cap_close(big_tx);
    let _ = cap_close(big_rx);
    print("[net:nf] PASS vshm_tcp_12k\n");

    // ---- Task 3: Full TCP flow control, half-close, graceful 4-way FIN & reconnect ----
    let fshm = shm_create(16384);
    if fshm <= 0 {
        fail("tcp_fsm_shm", fshm);
    }
    let fshm = fshm as u32;
    let fva = shm_map(fshm, 0, SHM_MAP_READ | SHM_MAP_WRITE);
    if fva <= 0 {
        fail("tcp_fsm_map", fva);
    }
    let fva = fva as usize;

    // 3a) Zero-window flow control backpressure & window-update recovery
    let fl = net_sock_create(ep, NET_PROTO_TCP).unwrap_or_else(|e| fail("fc_l", e));
    if let Err(e) = net_sock_bind(ep, fl, [0, 0, 0, 0], 7399) {
        fail("fc_bind", e);
    }
    if net_tcp_listen(ep, fl, 4) != E_OK {
        fail("fc_listen", E_IO);
    }
    let fc = net_sock_create(ep, NET_PROTO_TCP).unwrap_or_else(|e| fail("fc_c", e));
    if net_tcp_connect(ep, fc, [127, 0, 0, 1], 7399, 1000) != E_OK {
        fail("fc_conn", E_IO);
    }
    let (fa, _, _) = net_tcp_accept(ep, fl, 1000).unwrap_or_else(|e| fail("fc_acc", e));

    // Fill all 4 RX segments (5760 bytes) on server without reading -> server advertises wnd=0.
    unsafe {
        for i in 0..8640usize {
            *((fva as *mut u8).add(i)) = ((i.wrapping_mul(13)) ^ 0x3a) as u8;
        }
    }
    match net_tcp_send_shm(ep, fc, fshm, 0, 5760, 1000) {
        Ok(5760) => {}
        Ok(n) => fail("fc_fill_n", n as i64),
        Err(e) => fail("fc_fill", e),
    }
    // Peer RX is now full and advertised wnd=0 -> next send MUST hit E_AGAIN backpressure.
    match net_tcp_send_shm(ep, fc, fshm, 5760, 1440, 200) {
        Err(E_AGAIN) => {}
        Ok(n) => fail("fc_backpressure_ok", n as i64),
        Err(e) => fail("fc_backpressure_err", e),
    }
    // Drain 2880 bytes on server -> frees RX slots and triggers immediate Window Update ACK.
    match net_tcp_recv_shm(ep, fa, fshm, 8192, 2880, 1000) {
        Ok(2880) => {}
        Ok(n) => fail("fc_drain1_n", n as i64),
        Err(e) => fail("fc_drain1", e),
    }
    // Client window reopened -> can now send remaining 2880 bytes cleanly.
    match net_tcp_send_shm(ep, fc, fshm, 5760, 2880, 1000) {
        Ok(2880) => {}
        Ok(n) => fail("fc_resume_n", n as i64),
        Err(e) => fail("fc_resume", e),
    }
    // Verify first 2880 bytes and drain remaining 5760 bytes.
    unsafe {
        for i in 0..2880usize {
            let want = ((i.wrapping_mul(13)) ^ 0x3a) as u8;
            if *((fva as *const u8).add(8192 + i)) != want {
                fail("fc_chk1", i as i64);
            }
        }
    }
    let mut got_fc = 0usize;
    while got_fc < 5760 {
        match net_tcp_recv_shm(ep, fa, fshm, 8192 + got_fc as u32, (5760 - got_fc) as u32, 1000) {
            Ok(n) if n > 0 => got_fc += n as usize,
            Ok(_) => fail("fc_eof_early", got_fc as i64),
            Err(e) => fail("fc_drain2", e),
        }
    }
    unsafe {
        for i in 0..5760usize {
            let idx = 2880 + i;
            let want = ((idx.wrapping_mul(13)) ^ 0x3a) as u8;
            if *((fva as *const u8).add(8192 + i)) != want {
                fail("fc_chk2", idx as i64);
            }
        }
    }

    // 3b) Half-close (SHUT_WR): client closes write side, server reads EOF, server still replies!
    unsafe {
        core::ptr::copy_nonoverlapping(b"halfreq".as_ptr(), fva as *mut u8, 7);
    }
    match net_tcp_send_shm(ep, fc, fshm, 0, 7, 1000) {
        Ok(7) => {}
        Ok(n) => fail("hc_send_n", n as i64),
        Err(e) => fail("hc_send", e),
    }
    if net_tcp_shutdown(ep, fc, NET_SHUT_WR) != E_OK {
        fail("hc_shut", E_IO);
    }
    // Sending after SHUT_WR must fail with E_PIPE.
    match net_tcp_send_shm(ep, fc, fshm, 0, 1, 200) {
        Err(E_PIPE) => {}
        Ok(n) => fail("hc_send_after_ok", n as i64),
        Err(e) => fail("hc_send_after_err", e),
    }
    match net_tcp_recv_shm(ep, fa, fshm, 1024, 64, 1000) {
        Ok(7) => {}
        Ok(n) => fail("hc_srv_rx_n", n as i64),
        Err(e) => fail("hc_srv_rx", e),
    }
    match net_tcp_recv_shm(ep, fa, fshm, 1024, 64, 1000) {
        Ok(0) => {} // EOF received on server (CLOSE_WAIT)
        Ok(n) => fail("hc_srv_eof_n", n as i64),
        Err(e) => fail("hc_srv_eof", e),
    }
    // Server still sends response while in CLOSE_WAIT; client receives in FIN_WAIT_2.
    unsafe {
        core::ptr::copy_nonoverlapping(b"halfrep".as_ptr(), (fva + 2048) as *mut u8, 7);
    }
    match net_tcp_send_shm(ep, fa, fshm, 2048, 7, 1000) {
        Ok(7) => {}
        Ok(n) => fail("hc_rep_send_n", n as i64),
        Err(e) => fail("hc_rep_send", e),
    }
    match net_tcp_recv_shm(ep, fc, fshm, 3072, 64, 1000) {
        Ok(7) => {}
        Ok(n) => fail("hc_cli_rx_n", n as i64),
        Err(e) => fail("hc_cli_rx", e),
    }
    let mut hrep = [0u8; 7];
    unsafe {
        core::ptr::copy_nonoverlapping((fva + 3072) as *const u8, hrep.as_mut_ptr(), 7);
    }
    if &hrep != b"halfrep" {
        fail("hc_rep_bytes", E_IO);
    }
    // Server closes (LAST_ACK -> FIN|ACK); client reads EOF (TIME_WAIT) then closes.
    let _ = net_sock_close(ep, fa);
    match net_tcp_recv_shm(ep, fc, fshm, 3072, 64, 1000) {
        Ok(0) => {}
        Ok(n) => fail("hc_cli_eof_n", n as i64),
        Err(e) => fail("hc_cli_eof", e),
    }
    let _ = net_sock_close(ep, fc);
    let _ = net_sock_close(ep, fl);

    // 3c) Immediate disconnect/reconnect on the SAME port 7399 (TIME_WAIT reuse).
    let rl = net_sock_create(ep, NET_PROTO_TCP).unwrap_or_else(|e| fail("rc_l", e));
    if let Err(e) = net_sock_bind(ep, rl, [0, 0, 0, 0], 7399) {
        fail("rc_bind", e);
    }
    if net_tcp_listen(ep, rl, 4) != E_OK {
        fail("rc_listen", E_IO);
    }
    let rc = net_sock_create(ep, NET_PROTO_TCP).unwrap_or_else(|e| fail("rc_c", e));
    if net_tcp_connect(ep, rc, [127, 0, 0, 1], 7399, 1000) != E_OK {
        fail("rc_conn", E_IO);
    }
    let (ra, _, _) = net_tcp_accept(ep, rl, 1000).unwrap_or_else(|e| fail("rc_acc", e));
    unsafe {
        core::ptr::copy_nonoverlapping(b"reconn!".as_ptr(), fva as *mut u8, 7);
    }
    if net_tcp_send_shm(ep, rc, fshm, 0, 7, 1000) != Ok(7) {
        fail("rc_send", E_IO);
    }
    if net_tcp_recv_shm(ep, ra, fshm, 512, 64, 1000) != Ok(7) {
        fail("rc_recv", E_IO);
    }
    let _ = net_sock_close(ep, rc);
    let _ = net_sock_close(ep, ra);
    let _ = net_sock_close(ep, rl);

    // Allow TIME_WAIT (200ms) to expire and verify 0 active sockets / 0 waiters leaked.
    sleep_ms(280);
    match net_daemon_stats(ep) {
        Ok(st) if st.active_sockets == 0 && st.active_waiters == 0 => {}
        Ok(st) => fail("tcp_fsm_leak", ((st.active_sockets as i64) << 8) | (st.active_waiters as i64)),
        Err(e) => fail("tcp_fsm_stats", e),
    }
    let _ = shm_unmap(fva);
    let _ = cap_close(fshm);
    print("[net:nf] PASS tcp_full_fsm\n");

    let _ = shm_unmap(va);
    let _ = cap_close(shm);
    print("[net:nf] PASS\n");
    exit(0);
}
