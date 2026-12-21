// Network Foundation 0.1.0 socket engine.
// Included by svc_net.rs. Socket state is static: the 16 KiB EL0 stack cannot hold it.
// ipc_try_recv plus a pump means one parked recv does not stall other clients.
// Handles are (generation << 8) | slot. Generation never wraps; a reused slot fails the old handle.

const NF_SOCKS: usize = 16;
const NF_PER_PID: usize = 4;
const NF_BACKLOG: usize = 4;
const NF_WAITERS: usize = 16;
const NF_ARP_PEND: usize = 4;
const INTERNAL_OWNER: u32 = u32::MAX;
const NF_UDP_Q: usize = 4;
const NF_UDP_PAY: usize = 1472; // 1500 MTU - 20 IPv4 - 8 UDP. Not the 64 KiB SHM window.
const NF_TCP_Q: usize = 4;
const NF_TCP_PAY: usize = 1440; // existing sender rejects TCP segments longer than 1460 including the 20-byte header
const NF_INJ: usize = 16;

const S_UDP: u8 = 1;
const S_LISTEN: u8 = 2;
const S_SYN_SENT: u8 = 3;
const S_SYN_RCVD: u8 = 4;
const S_ESTAB: u8 = 5;
const S_FIN_WAIT_1: u8 = 6;
const S_FIN_WAIT_2: u8 = 7;
const S_CLOSING: u8 = 8;
const S_CLOSE_WAIT: u8 = 9;
const S_LAST_ACK: u8 = 10;
const S_TIME_WAIT: u8 = 11;

const W_UDP: u8 = 1;
const W_UDP_SHM: u8 = 2;
const W_ACCEPT: u8 = 3;
const W_CONNECT: u8 = 4;
const W_TCP_RX: u8 = 5;
const W_POLL: u8 = 6;
const W_ARP_TX: u8 = 7;
const W_PING: u8 = 8;
const W_UDP_ECHO: u8 = 9;
const W_HTTP: u8 = 10;

const F_FIN: u8 = 0x01;
const F_SYN: u8 = 0x02;
const F_RST: u8 = 0x04;
const F_PSH: u8 = 0x08;
const F_ACK: u8 = 0x10;

#[derive(Clone, Copy)]
struct UdpItem {
    src_ip: [u8; 4],
    src_port: u16,
    len: u16,
    data: [u8; NF_UDP_PAY],
}

impl UdpItem {
    const fn empty() -> Self {
        Self { src_ip: [0; 4], src_port: 0, len: 0, data: [0; NF_UDP_PAY] }
    }
}

#[derive(Clone, Copy)]
struct TcpItem {
    seq: u32,
    len: u16,
    data: [u8; NF_TCP_PAY],
}

impl TcpItem {
    const fn empty() -> Self {
        Self { seq: 0, len: 0, data: [0; NF_TCP_PAY] }
    }
}

#[derive(Clone, Copy)]
struct Sock {
    used: bool,
    gen: u32,
    owner: u32,
    proto: u8,
    state: u8,
    local_port: u16,
    peer_ip: [u8; 4],
    peer_port: u16,
    has_parent: bool,
    parent: u8,
    child: [u8; NF_BACKLOG],
    child_n: u8,
    snd_una: u32,
    snd_nxt: u32,
    rcv_nxt: u32,
    peer_wnd: u16,
    retries: u8,
    retrans_at: u64,
    eof: bool,
    shut_rd: bool,
    shut_wr: bool,
    failed: bool,
    u_head: u8,
    u_n: u8,
    uq: [UdpItem; NF_UDP_Q],
    tx_head: u8,
    tx_n: u8,
    tx: [TcpItem; NF_TCP_Q],
    rx_head: u8,
    rx_n: u8,
    rx: [TcpItem; NF_TCP_Q],
}

impl Sock {
    const fn empty() -> Self {
        Self {
            used: false,
            gen: 0,
            owner: 0,
            proto: 0,
            state: 0,
            local_port: 0,
            peer_ip: [0; 4],
            peer_port: 0,
            has_parent: false,
            parent: 0,
            child: [0; NF_BACKLOG],
            child_n: 0,
            snd_una: 0,
            snd_nxt: 0,
            rcv_nxt: 0,
            peer_wnd: (NF_TCP_Q * NF_TCP_PAY) as u16,
            retries: 0,
            retrans_at: 0,
            eof: false,
            shut_rd: false,
            shut_wr: false,
            failed: false,
            u_head: 0,
            u_n: 0,
            uq: [UdpItem::empty(); NF_UDP_Q],
            tx_head: 0,
            tx_n: 0,
            tx: [TcpItem::empty(); NF_TCP_Q],
            rx_head: 0,
            rx_n: 0,
            rx: [TcpItem::empty(); NF_TCP_Q],
        }
    }
}

#[derive(Clone, Copy)]
struct Waiter {
    used: bool,
    owner: u32,
    reply: u32,
    sock: u8,
    kind: u8,
    deadline: u64,
    shm: u32,
    off: u32,
    maxl: u32,
    want: u32,
    aux: u64,
}

impl Waiter {
    const fn empty() -> Self {
        Self {
            used: false,
            owner: 0,
            reply: 0,
            sock: u8::MAX,
            kind: 0,
            deadline: 0,
            shm: CAP_NONE,
            off: 0,
            maxl: 0,
            want: 0,
            aux: 0,
        }
    }
}

#[derive(Clone, Copy)]
struct ArpPend {
    used: bool,
    hop: [u8; 4],
    dst: [u8; 4],
    proto: u8,
    len: u16,
    data: [u8; 1480],
    next_arp_at: u64,
    deadline: u64,
    retries: u8,
    waiter_idx: u8,
}

impl ArpPend {
    const fn empty() -> Self {
        Self {
            used: false,
            hop: [0; 4],
            dst: [0; 4],
            proto: 0,
            len: 0,
            data: [0; 1480],
            next_arp_at: 0,
            deadline: 0,
            retries: 0,
            waiter_idx: u8::MAX,
        }
    }
}

#[derive(Clone, Copy)]
struct HttpState {
    active: bool,
    sock: u8,
    waiter: u8,
    sent_req: bool,
    req_len: u16,
    req: [u8; 128],
    rx_len: u16,
    rx: [u8; 1024],
}

impl HttpState {
    const fn empty() -> Self {
        Self {
            active: false,
            sock: u8::MAX,
            waiter: u8::MAX,
            sent_req: false,
            req_len: 0,
            req: [0; 128],
            rx_len: 0,
            rx: [0; 1024],
        }
    }
}

#[derive(Clone, Copy)]
struct Inj {
    src: [u8; 4],
    dst: [u8; 4],
    proto: u8,
    len: u16,
    data: [u8; 1500],
}

impl Inj {
    const fn empty() -> Self {
        Self { src: [0; 4], dst: [0; 4], proto: 0, len: 0, data: [0; 1500] }
    }
}

struct Nf {
    socks: [Sock; NF_SOCKS],
    waiters: [Waiter; NF_WAITERS],
    arp_pend: [ArpPend; NF_ARP_PEND],
    http: HttpState,
    inj: [Inj; NF_INJ],
    inj_head: u8,
    inj_n: u8,
    draining: bool,
    next_reap: u64,
    eph: u16,
    next_gen: u32,
    stats: NetDaemonStats,
}

impl Nf {
    // Inactive slots may start with zero field values. Each allocator sets
    // handles, windows and sentinel indices when activating a slot.
    const fn bss_image() -> Self {
        Self {
            socks: [Sock { peer_wnd: 0, ..Sock::empty() }; NF_SOCKS],
            waiters: [Waiter { sock: 0, shm: 0, ..Waiter::empty() }; NF_WAITERS],
            arp_pend: [ArpPend { waiter_idx: 0, ..ArpPend::empty() }; NF_ARP_PEND],
            http: HttpState { sock: 0, waiter: 0, ..HttpState::empty() },
            inj: [Inj::empty(); NF_INJ],
            inj_head: 0,
            inj_n: 0,
            draining: false,
            next_reap: 0,
            eph: 0,
            next_gen: 0,
            stats: NetDaemonStats::empty(),
        }
    }
}

fn take_network_state() -> Option<&'static mut Nf> {
    use core::sync::atomic::{AtomicBool, Ordering};

    #[link_section = ".bss"]
    static mut NETWORK_STATE: Nf = Nf::bss_image();
    static TAKEN: AtomicBool = AtomicBool::new(false);
    if TAKEN.swap(true, Ordering::AcqRel) {
        return None;
    }
    // SAFETY: the typed static has a valid const initializer. Only this call
    // wins the permanent take flag. All later accesses borrow its result.
    let state = unsafe { &mut *core::ptr::addr_of_mut!(NETWORK_STATE) };
    state.next_gen = 1;
    state.eph = 49152;
    Some(state)
}

fn handle_of(slot: usize, gen: u32) -> u64 {
    ((gen as u64) << 8) | (slot as u64)
}

fn pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    let mut info = ProcInfo::empty();
    for slot in 0..32 {
        if sysinfo_proc(slot, &mut info) == E_OK && info.pid == pid && info.state == 1 {
            return true;
        }
    }
    false
}

fn is_local(stack: &NetStack, ip: [u8; 4]) -> bool {
    ip[0] == 127 || ip == stack.ip
}

fn reply_now(cap: u32, rep: &IpcMsg) {
    let _ = ipc_reply(cap, rep);
}

fn reply_err(cap: u32, err: i64) {
    let mut rep = IpcMsg::empty();
    rep.tag = err as u64;
    reply_now(cap, &rep);
}

fn drop_cap(cap: u32) {
    if cap != CAP_NONE {
        let _ = cap_close(cap);
    }
}

fn shm_validate(cap: u32, off: u32, len: u32, max_len: usize, want_write: bool) -> Result<u64, i64> {
    if len == 0 || (len as usize) > max_len {
        return Err(E_INVAL);
    }
    let mut info = ShmInfo::empty();
    let rc = shm_info(cap, &mut info);
    if rc != E_OK {
        return Err(if rc == 0 { E_BADCAP } else { rc });
    }
    if (info.rights & RIGHT_SHM_READ) == 0 {
        return Err(E_PERM);
    }
    if want_write && (info.rights & RIGHT_SHM_WRITE) == 0 {
        return Err(E_PERM);
    }
    if (off as u64).saturating_add(len as u64) > info.size_bytes {
        return Err(E_INVAL);
    }
    Ok(info.size_bytes)
}

fn shm_read(cap: u32, off: u32, len: u32, dst: &mut [u8]) -> Result<(), i64> {
    if (len as usize) > dst.len() {
        return Err(E_INVAL);
    }
    shm_validate(cap, off, len, NET_SHM_MAX_TRANSFER, false)?;
    let va = shm_map(cap, 0, SHM_MAP_READ);
    if va <= 0 {
        return Err(if va == 0 { E_PERM } else { va });
    }
    unsafe {
        core::ptr::copy_nonoverlapping(
            (va as usize + off as usize) as *const u8,
            dst.as_mut_ptr(),
            len as usize,
        );
    }
    let _ = shm_unmap(va as usize);
    Ok(())
}

fn shm_write(cap: u32, off: u32, src: &[u8]) -> Result<(), i64> {
    let len = src.len() as u32;
    shm_validate(cap, off, len, NET_SHM_MAX_TRANSFER, true)?;
    let va = shm_map(cap, 0, SHM_MAP_READ | SHM_MAP_WRITE);
    if va <= 0 {
        return Err(if va == 0 { E_PERM } else { va });
    }
    unsafe {
        core::ptr::copy_nonoverlapping(src.as_ptr(), (va as usize + off as usize) as *mut u8, src.len());
    }
    let _ = shm_unmap(va as usize);
    Ok(())
}

impl Nf {
    fn lookup(&self, owner: u32, handle: u64) -> Result<usize, i64> {
        let slot = (handle & 0xff) as usize;
        let gen = (handle >> 8) as u32;
        if slot >= NF_SOCKS {
            return Err(E_BADCAP);
        }
        let s = &self.socks[slot];
        if !s.used || s.gen != gen {
            return Err(E_BADCAP);
        }
        if s.owner != owner {
            return Err(E_PERM);
        }
        Ok(slot)
    }

    fn lookup_slot(&self, owner: u32, slot: u8) -> Result<usize, i64> {
        let i = slot as usize;
        if i >= NF_SOCKS || !self.socks[i].used || self.socks[i].owner != owner {
            return Err(E_PERM);
        }
        Ok(i)
    }

    fn alloc(&mut self, owner: u32, proto: u8) -> Result<usize, i64> {
        if owner != INTERNAL_OWNER {
            let mut n = 0usize;
            for s in &self.socks {
                if s.used && s.owner == owner {
                    n += 1;
                }
            }
            if n >= NF_PER_PID {
                return Err(E_NOSPC);
            }
        }
        if self.next_gen == u32::MAX {
            return Err(E_NOMEM);
        }
        for i in 0..NF_SOCKS {
            if !self.socks[i].used {
                let gen = self.next_gen;
                self.next_gen += 1;
                // In-place clear. Assigning Sock::empty() would copy a 17 KiB value through the 16 KiB stack.
                unsafe {
                    core::ptr::write_bytes(&mut self.socks[i] as *mut Sock, 0, 1);
                }
                self.socks[i].used = true;
                self.socks[i].gen = gen;
                self.socks[i].owner = owner;
                self.socks[i].proto = proto;
                self.socks[i].state = if proto == NET_PROTO_UDP { S_UDP } else { 0 };
                return Ok(i);
            }
        }
        Err(E_NOMEM)
    }

    fn alloc_port(&mut self) -> Result<u16, i64> {
        for _ in 0..64 {
            let p = self.eph;
            self.eph = if self.eph >= 65000 { 49152 } else { self.eph + 1 };
            if !self.socks.iter().any(|s| s.used && s.local_port == p) {
                return Ok(p);
            }
        }
        Err(E_NOSPC)
    }

    fn bind_sock(&mut self, idx: usize, port: u16) -> Result<u16, i64> {
        let port = if port == 0 { self.alloc_port()? } else { port };
        let proto = self.socks[idx].proto;
        for (i, s) in self.socks.iter().enumerate() {
            if i != idx
                && s.used
                && s.proto == proto
                && s.local_port == port
                && !s.has_parent
                && s.state != S_TIME_WAIT
                && s.owner != INTERNAL_OWNER
            {
                return Err(E_BUSY);
            }
        }
        self.socks[idx].local_port = port;
        Ok(port)
    }

    fn cancel_sock(&mut self, idx: usize, err: i64) {
        for wi in 0..NF_WAITERS {
            if self.waiters[wi].used && self.waiters[wi].sock as usize == idx {
                self.clear_arp_pend_for_waiter(wi as u8);
                self.settle(wi, err, &[]);
            }
        }
    }

    fn free_sock(&mut self, idx: usize) {
        if !self.socks[idx].used {
            return;
        }
        self.cancel_sock(idx, E_PIPE);
        let parent = self.socks[idx].parent;
        if self.socks[idx].has_parent {
            let p = parent as usize;
            if p < NF_SOCKS && self.socks[p].used {
                let mut n = 0u8;
                let mut kept = [0u8; NF_BACKLOG];
                for i in 0..self.socks[p].child_n as usize {
                    let c = self.socks[p].child[i];
                    if c as usize != idx && (n as usize) < kept.len() {
                        kept[n as usize] = c;
                        n += 1;
                    }
                }
                self.socks[p].child = kept;
                self.socks[p].child_n = n;
            }
        }
        let children = self.socks[idx].child;
        let cn = self.socks[idx].child_n;
        self.socks[idx].used = false;
        for i in 0..cn as usize {
            let c = children[i] as usize;
            if c < NF_SOCKS {
                self.free_sock(c);
            }
        }
    }

    fn udp_enqueue(&mut self, dport: u16, src: [u8; 4], sport: u16, data: &[u8]) -> bool {
        if data.len() > NF_UDP_PAY {
            self.stats.bad_packets = self.stats.bad_packets.saturating_add(1);
            return false;
        }
        for s in &mut self.socks {
            if s.used && s.proto == NET_PROTO_UDP && s.local_port == dport {
                if s.u_n as usize >= NF_UDP_Q {
                    return false;
                }
                let slot = ((s.u_head as usize) + (s.u_n as usize)) % NF_UDP_Q;
                s.uq[slot].src_ip = src;
                s.uq[slot].src_port = sport;
                s.uq[slot].len = data.len() as u16;
                s.uq[slot].data[..data.len()].copy_from_slice(data);
                s.u_n += 1;
                return true;
            }
        }
        false
    }

    fn udp_pop(&mut self, idx: usize) -> Option<UdpItem> {
        let s = &mut self.socks[idx];
        if s.u_n == 0 {
            return None;
        }
        let item = s.uq[s.u_head as usize];
        s.u_head = ((s.u_head as usize + 1) % NF_UDP_Q) as u8;
        s.u_n -= 1;
        Some(item)
    }

    fn enqueue_inj(&mut self, src: [u8; 4], dst: [u8; 4], proto: u8, seg: &[u8]) -> bool {
        if self.inj_n as usize >= NF_INJ || seg.len() > 1500 {
            self.stats.bad_packets = self.stats.bad_packets.saturating_add(1);
            return false;
        }
        let i = ((self.inj_head as usize) + (self.inj_n as usize)) % NF_INJ;
        self.inj[i].src = src;
        self.inj[i].dst = dst;
        self.inj[i].proto = proto;
        self.inj[i].len = seg.len() as u16;
        self.inj[i].data[..seg.len()].copy_from_slice(seg);
        self.inj_n += 1;
        true
    }

    #[inline(never)]
    fn drain(&mut self, stack: &mut NetStack) {
        if self.draining {
            return;
        }
        self.draining = true;
        while self.inj_n > 0 {
            let i = self.inj_head as usize;
            self.inj_head = ((self.inj_head as usize + 1) % NF_INJ) as u8;
            self.inj_n -= 1;
            let src = self.inj[i].src;
            let dst = self.inj[i].dst;
            let proto = self.inj[i].proto;
            let len = self.inj[i].len as usize;
            let mut seg = [0u8; 1500];
            seg[..len].copy_from_slice(&self.inj[i].data[..len]);
            self.input_l4(stack, src, dst, proto, &seg[..len]);
        }
        self.draining = false;
    }

    #[inline(never)]
    fn clear_arp_pend_for_waiter(&mut self, wi: u8) {
        for p in &mut self.arp_pend {
            if p.used && p.waiter_idx == wi {
                p.used = false;
                p.waiter_idx = u8::MAX;
            }
        }
    }

    #[inline(never)]
    fn send_ipv4_nb(
        &mut self,
        stack: &mut NetStack,
        dst: [u8; 4],
        proto: u8,
        data: &[u8],
        waiter_idx: u8,
    ) -> Result<bool, i64> {
        if data.len() > 1480 {
            return Err(E_OVERFLOW);
        }
        let hop = stack.next_hop(dst);
        if let Some(mac) = stack.arp_lookup(hop) {
            let (ok, reset) = stack.send_ipv4_recover(mac, dst, proto, data);
            if reset {
                self.stats.nic_resets = self.stats.nic_resets.saturating_add(1);
            }
            return if ok { Ok(true) } else { Err(E_IO) };
        }
        for p in &mut self.arp_pend {
            if !p.used {
                let now = uptime_ms();
                p.used = true;
                p.hop = hop;
                p.dst = dst;
                p.proto = proto;
                p.len = data.len() as u16;
                p.data[..data.len()].copy_from_slice(data);
                p.retries = 0;
                p.next_arp_at = now.saturating_add(250);
                p.deadline = now.saturating_add(1200);
                p.waiter_idx = waiter_idx;
                stack.send_arp_request(hop);
                return Ok(false);
            }
        }
        Err(E_BUSY)
    }

    #[inline(never)]
    fn flush_arp(&mut self, stack: &mut NetStack, sip: [u8; 4], smac: [u8; 6]) {
        for i in 0..NF_ARP_PEND {
            if !self.arp_pend[i].used || self.arp_pend[i].hop != sip {
                continue;
            }
            let dst = self.arp_pend[i].dst;
            let proto = self.arp_pend[i].proto;
            let len = self.arp_pend[i].len as usize;
            let widx = self.arp_pend[i].waiter_idx;
            let mut pkt = [0u8; 1480];
            pkt[..len].copy_from_slice(&self.arp_pend[i].data[..len]);
            self.arp_pend[i].used = false;
            self.arp_pend[i].waiter_idx = u8::MAX;

            let (ok, reset) = stack.send_ipv4_recover(smac, dst, proto, &pkt[..len]);
            if reset {
                self.stats.nic_resets = self.stats.nic_resets.saturating_add(1);
            }
            if ok {
                self.stats.tx_frames = self.stats.tx_frames.saturating_add(1);
                if proto == IP_PROTO_UDP && widx != u8::MAX {
                    self.stats.udp_tx = self.stats.udp_tx.saturating_add(1);
                } else if proto == IP_PROTO_TCP {
                    self.stats.tcp_tx_segs = self.stats.tcp_tx_segs.saturating_add(1);
                }
            }
            if widx != u8::MAX {
                let wi = widx as usize;
                if wi < NF_WAITERS && self.waiters[wi].used && self.waiters[wi].kind == W_ARP_TX {
                    if ok {
                        if self.waiters[wi].want == 1 {
                            let bytes = (self.waiters[wi].aux as u32).to_le_bytes();
                            self.settle(wi, E_OK, &bytes);
                        } else {
                            self.settle(wi, E_OK, &[]);
                        }
                    } else {
                        self.settle(wi, E_IO, &[]);
                    }
                }
            }
        }
    }

    #[inline(never)]
    fn udp_output_nb(
        &mut self,
        stack: &mut NetStack,
        owner: u32,
        idx: usize,
        dst: [u8; 4],
        dport: u16,
        data: &[u8],
        reply: u32,
        is_shm: bool,
    ) -> Result<(), i64> {
        if data.len() > NF_UDP_PAY {
            return Err(E_OVERFLOW);
        }
        if self.socks[idx].local_port == 0 || self.socks[idx].proto != NET_PROTO_UDP {
            return Err(E_INVAL);
        }
        let sport = self.socks[idx].local_port;
        let src_ip = if dst[0] == 127 { [127, 0, 0, 1] } else { stack.ip };
        let mut udp = [0u8; 1480];
        let ulen = 8 + data.len();
        udp[0..2].copy_from_slice(&sport.to_be_bytes());
        udp[2..4].copy_from_slice(&dport.to_be_bytes());
        udp[4..6].copy_from_slice(&(ulen as u16).to_be_bytes());
        udp[8..ulen].copy_from_slice(data);
        let csum = transport_checksum(src_ip, dst, IP_PROTO_UDP, &udp[..ulen]);
        udp[6..8].copy_from_slice(&csum.to_be_bytes());
        if is_local(stack, dst) {
            if self.udp_enqueue(dport, src_ip, sport, data) {
                self.stats.udp_tx = self.stats.udp_tx.saturating_add(1);
                self.stats.udp_rx = self.stats.udp_rx.saturating_add(1);
                if is_shm {
                    reply_now(reply, &IpcMsg::from_bytes(0, &(data.len() as u32).to_le_bytes()));
                } else {
                    reply_now(reply, &IpcMsg::from_bytes(0, &[]));
                }
                Ok(())
            } else {
                Err(E_TIMEOUT)
            }
        } else if stack.arp_lookup(stack.next_hop(dst)).is_some() {
            self.send_ipv4_nb(stack, dst, IP_PROTO_UDP, &udp[..ulen], u8::MAX)?;
            self.stats.udp_tx = self.stats.udp_tx.saturating_add(1);
            self.stats.tx_frames = self.stats.tx_frames.saturating_add(1);
            if is_shm {
                reply_now(reply, &IpcMsg::from_bytes(0, &(data.len() as u32).to_le_bytes()));
            } else {
                reply_now(reply, &IpcMsg::from_bytes(0, &[]));
            }
            Ok(())
        } else {
            let Some(wi) = self.park_ext(
                owner,
                reply,
                idx,
                W_ARP_TX,
                1200,
                CAP_NONE,
                0,
                0,
                is_shm as u32,
                data.len() as u64,
            ) else {
                return Err(E_BUSY);
            };
            if let Err(e) = self.send_ipv4_nb(stack, dst, IP_PROTO_UDP, &udp[..ulen], wi as u8) {
                self.waiters[wi].used = false;
                return Err(e);
            }
            Ok(())
        }
    }

    fn rcv_wnd(&self, idx: usize) -> u16 {
        let free_slots = NF_TCP_Q.saturating_sub(self.socks[idx].rx_n as usize);
        (free_slots * NF_TCP_PAY) as u16
    }

    #[inline(never)]
    fn tcp_send_raw(
        &mut self,
        stack: &mut NetStack,
        src: [u8; 4],
        dst: [u8; 4],
        sport: u16,
        dport: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        wnd: u16,
        data: &[u8],
    ) -> bool {
        if data.len() > NF_TCP_PAY {
            return false;
        }
        let tlen = 20 + data.len();
        let mut seg = [0u8; 1460];
        seg[0..2].copy_from_slice(&sport.to_be_bytes());
        seg[2..4].copy_from_slice(&dport.to_be_bytes());
        seg[4..8].copy_from_slice(&seq.to_be_bytes());
        seg[8..12].copy_from_slice(&ack.to_be_bytes());
        seg[12] = 0x50;
        seg[13] = flags;
        seg[14..16].copy_from_slice(&wnd.to_be_bytes());
        seg[20..tlen].copy_from_slice(data);
        let csum = transport_checksum(src, dst, IP_PROTO_TCP, &seg[..tlen]);
        seg[16..18].copy_from_slice(&csum.to_be_bytes());
        if is_local(stack, dst) {
            self.stats.tcp_tx_segs = self.stats.tcp_tx_segs.saturating_add(1);
            self.enqueue_inj(src, dst, IP_PROTO_TCP, &seg[..tlen])
        } else {
            match self.send_ipv4_nb(stack, dst, IP_PROTO_TCP, &seg[..tlen], u8::MAX) {
                Ok(true) => {
                    self.stats.tcp_tx_segs = self.stats.tcp_tx_segs.saturating_add(1);
                    self.stats.tx_frames = self.stats.tx_frames.saturating_add(1);
                    true
                }
                Ok(false) => true, // queued pending ARP without blocking
                Err(_) => false,
            }
        }
    }

    fn tcp_emit(&mut self, stack: &mut NetStack, idx: usize, flags: u8, seq: u32, data: &[u8]) -> bool {
        let src = if self.socks[idx].peer_ip[0] == 127 {
            [127, 0, 0, 1]
        } else {
            stack.ip
        };
        let dst = self.socks[idx].peer_ip;
        let sport = self.socks[idx].local_port;
        let dport = self.socks[idx].peer_port;
        let ack = self.socks[idx].rcv_nxt;
        let wnd = self.rcv_wnd(idx);
        self.tcp_send_raw(stack, src, dst, sport, dport, seq, ack, flags, wnd, data)
    }

    fn iss_for(&self) -> Result<u32, i64> {
        let mut b = [0u8; 4];
        if getrandom(&mut b) != 4 {
            Err(E_NOTFOUND)
        } else {
            Ok(u32::from_le_bytes(b))
        }
    }

    fn input_l4(&mut self, stack: &mut NetStack, src: [u8; 4], dst: [u8; 4], proto: u8, seg: &[u8]) {
        if !self.csum_ok(src, dst, proto, seg) {
            self.stats.bad_packets = self.stats.bad_packets.saturating_add(1);
            return;
        }
        if proto == IP_PROTO_UDP {
            self.udp_input(src, seg);
        } else if proto == IP_PROTO_TCP {
            self.tcp_input(stack, src, dst, seg);
        }
    }

    #[inline(never)]
    fn csum_ok(&mut self, src: [u8; 4], dst: [u8; 4], proto: u8, seg: &[u8]) -> bool {
        if seg.len() < 8 || seg.len() > 1500 {
            return false;
        }
        let at = if proto == IP_PROTO_UDP { 6 } else { 16 };
        if seg.len() < at + 2 {
            return false;
        }
        let got = u16::from_be_bytes([seg[at], seg[at + 1]]);
        if got == 0 {
            return false;
        }
        let mut tmp = [0u8; 1500];
        tmp[..seg.len()].copy_from_slice(seg);
        tmp[at] = 0;
        tmp[at + 1] = 0;
        transport_checksum(src, dst, proto, &tmp[..seg.len()]) == got
    }

    fn udp_input(&mut self, src: [u8; 4], seg: &[u8]) {
        if seg.len() < 8 {
            self.stats.bad_packets = self.stats.bad_packets.saturating_add(1);
            return;
        }
        let sport = u16::from_be_bytes([seg[0], seg[1]]);
        let dport = u16::from_be_bytes([seg[2], seg[3]]);
        let ulen = u16::from_be_bytes([seg[4], seg[5]]) as usize;
        if ulen < 8 || ulen > seg.len() || ulen - 8 > NF_UDP_PAY {
            self.stats.bad_packets = self.stats.bad_packets.saturating_add(1);
            return;
        }
        for wi in 0..NF_WAITERS {
            if self.waiters[wi].used
                && self.waiters[wi].kind == W_UDP_ECHO
                && self.waiters[wi].aux as u16 == dport
            {
                let n = (ulen - 8).min(48);
                let mut tmp = [0u8; 48];
                tmp[..n].copy_from_slice(&seg[8..8 + n]);
                self.stats.udp_rx = self.stats.udp_rx.saturating_add(1);
                self.settle(wi, E_OK, &tmp[..n]);
                return;
            }
        }
        if self.udp_enqueue(dport, src, sport, &seg[8..ulen]) {
            self.stats.udp_rx = self.stats.udp_rx.saturating_add(1);
        }
    }

    fn tcp_input(&mut self, stack: &mut NetStack, src: [u8; 4], dst: [u8; 4], seg: &[u8]) {
        if seg.len() < 20 {
            self.stats.bad_packets = self.stats.bad_packets.saturating_add(1);
            return;
        }
        let doff = ((seg[12] >> 4) as usize) * 4;
        if doff < 20 || doff > seg.len() {
            self.stats.bad_packets = self.stats.bad_packets.saturating_add(1);
            return;
        }
        let sport = u16::from_be_bytes([seg[0], seg[1]]);
        let dport = u16::from_be_bytes([seg[2], seg[3]]);
        let seq = u32::from_be_bytes([seg[4], seg[5], seg[6], seg[7]]);
        let ack = u32::from_be_bytes([seg[8], seg[9], seg[10], seg[11]]);
        let flags = seg[13];
        let win = u16::from_be_bytes([seg[14], seg[15]]);
        let payload = &seg[doff..];
        self.stats.tcp_rx_segs = self.stats.tcp_rx_segs.saturating_add(1);

        let mut found = None;
        for i in 0..NF_SOCKS {
            let s = &self.socks[i];
            if s.used
                && s.proto == NET_PROTO_TCP
                && s.local_port == dport
                && s.state != S_LISTEN
                && s.peer_port == sport
                && s.peer_ip == src
            {
                found = Some(i);
                break;
            }
        }
        // Allow fresh SYN reconnect to supersede a lingering TIME_WAIT socket on the same 4-tuple.
        if let Some(tw) = found {
            if self.socks[tw].state == S_TIME_WAIT && (flags & F_SYN) != 0 && (flags & F_ACK) == 0 {
                self.free_sock(tw);
                found = None;
            }
        }
        if found.is_none() && (flags & F_SYN) != 0 && (flags & F_ACK) == 0 {
            for i in 0..NF_SOCKS {
                let s = &self.socks[i];
                if s.used && s.state == S_LISTEN && s.local_port == dport {
                    found = Some(i);
                    break;
                }
            }
        }
        let Some(idx) = found else {
            if (flags & F_RST) == 0 {
                let _ = self.tcp_send_raw(stack, dst, src, dport, sport, ack, seq.wrapping_add(1), F_RST | F_ACK, 0, &[]);
            }
            return;
        };
        if self.socks[idx].state == S_LISTEN {
            self.tcp_on_listen(stack, idx, src, sport, seq, flags, win);
            return;
        }
        if (flags & F_RST) != 0 {
            self.socks[idx].failed = true;
            self.free_sock(idx);
            return;
        }
        self.tcp_on_conn(stack, idx, seq, ack, flags, win, payload);
    }

    fn tcp_on_listen(&mut self, stack: &mut NetStack, idx: usize, src: [u8; 4], sport: u16, seq: u32, flags: u8, win: u16) {
        if (flags & F_SYN) == 0 || (self.socks[idx].child_n as usize) >= NF_BACKLOG {
            return;
        }
        let owner = self.socks[idx].owner;
        let lport = self.socks[idx].local_port;
        let Ok(iss) = self.iss_for() else {
            return;
        };
        let Ok(c) = self.alloc(owner, NET_PROTO_TCP) else {
            return;
        };
        self.socks[c].state = S_SYN_RCVD;
        self.socks[c].local_port = lport;
        self.socks[c].peer_ip = src;
        self.socks[c].peer_port = sport;
        self.socks[c].has_parent = true;
        self.socks[c].parent = idx as u8;
        self.socks[c].snd_una = iss;
        self.socks[c].snd_nxt = iss.wrapping_add(1);
        self.socks[c].rcv_nxt = seq.wrapping_add(1);
        self.socks[c].peer_wnd = win;
        self.socks[c].retries = 0;
        self.socks[c].retrans_at = uptime_ms().saturating_add(250);
        let n = self.socks[idx].child_n as usize;
        self.socks[idx].child[n] = c as u8;
        self.socks[idx].child_n += 1;
        let _ = self.tcp_emit(stack, c, F_SYN | F_ACK, iss, &[]);
    }

    fn tcp_on_conn(&mut self, stack: &mut NetStack, idx: usize, seq: u32, ack: u32, flags: u8, win: u16, payload: &[u8]) {
        let state = self.socks[idx].state;
        if state == S_TIME_WAIT {
            if (flags & F_FIN) != 0 {
                self.socks[idx].retrans_at = uptime_ms().saturating_add(200);
                let _ = self.tcp_emit(stack, idx, F_ACK, self.socks[idx].snd_nxt, &[]);
            }
            return;
        }
        if state == S_SYN_RCVD && (flags & F_SYN) != 0 && (flags & F_ACK) == 0 {
            let seq_syn = self.socks[idx].snd_una;
            let _ = self.tcp_emit(stack, idx, F_SYN | F_ACK, seq_syn, &[]);
            return;
        }
        if (flags & F_ACK) != 0 {
            let una = self.socks[idx].snd_una;
            let nxt = self.socks[idx].snd_nxt;
            let covered = ack.wrapping_sub(una) <= nxt.wrapping_sub(una);
            if !covered && state != S_SYN_SENT {
                self.stats.bad_packets = self.stats.bad_packets.saturating_add(1);
                return;
            }
            if covered {
                self.socks[idx].peer_wnd = win;
                if ack != una {
                    self.socks[idx].retries = 0;
                    self.socks[idx].retrans_at = uptime_ms().saturating_add(250);
                }
                self.socks[idx].snd_una = ack;
                while self.socks[idx].tx_n > 0 {
                    let h = self.socks[idx].tx_head as usize;
                    let end = self.socks[idx].tx[h].seq.wrapping_add(self.socks[idx].tx[h].len as u32);
                    if ack.wrapping_sub(end) > 0x8000_0000 && ack != end {
                        break;
                    }
                    self.socks[idx].tx_head = ((h + 1) % NF_TCP_Q) as u8;
                    self.socks[idx].tx_n -= 1;
                }
                if state == S_FIN_WAIT_1 && ack == self.socks[idx].snd_nxt {
                    self.socks[idx].state = S_FIN_WAIT_2;
                    self.socks[idx].retries = 0;
                    self.socks[idx].retrans_at = uptime_ms().saturating_add(2000);
                } else if state == S_CLOSING && ack == self.socks[idx].snd_nxt {
                    self.socks[idx].state = S_TIME_WAIT;
                    self.socks[idx].retrans_at = uptime_ms().saturating_add(200);
                    return;
                } else if state == S_LAST_ACK && ack == self.socks[idx].snd_nxt {
                    self.free_sock(idx);
                    return;
                }
            }
        }
        if state == S_SYN_SENT && (flags & (F_SYN | F_ACK)) == (F_SYN | F_ACK) && ack == self.socks[idx].snd_nxt {
            self.socks[idx].rcv_nxt = seq.wrapping_add(1);
            self.socks[idx].peer_wnd = win;
            self.socks[idx].state = S_ESTAB;
            self.socks[idx].retries = 0;
            let _ = self.tcp_emit(stack, idx, F_ACK, self.socks[idx].snd_nxt, &[]);
            return;
        }
        if state == S_SYN_RCVD && (flags & F_ACK) != 0 && ack == self.socks[idx].snd_nxt {
            self.socks[idx].state = S_ESTAB;
            self.socks[idx].retries = 0;
        }
        if self.socks[idx].state == S_LAST_ACK {
            if (flags & F_FIN) != 0 {
                let fseq = self.socks[idx].snd_nxt.wrapping_sub(1);
                let _ = self.tcp_emit(stack, idx, F_FIN | F_ACK, fseq, &[]);
            }
            return;
        }
        let cur = self.socks[idx].state;
        if cur == S_ESTAB || cur == S_FIN_WAIT_1 || cur == S_FIN_WAIT_2 || cur == S_CLOSE_WAIT {
            if !payload.is_empty() && seq == self.socks[idx].rcv_nxt {
                if self.socks[idx].shut_rd {
                    self.socks[idx].rcv_nxt = self.socks[idx].rcv_nxt.wrapping_add(payload.len() as u32);
                    let _ = self.tcp_emit(stack, idx, F_ACK, self.socks[idx].snd_nxt, &[]);
                } else if (self.socks[idx].rx_n as usize) < NF_TCP_Q {
                    let n = payload.len().min(NF_TCP_PAY);
                    let slot = ((self.socks[idx].rx_head as usize) + (self.socks[idx].rx_n as usize)) % NF_TCP_Q;
                    self.socks[idx].rx[slot].seq = seq;
                    self.socks[idx].rx[slot].len = n as u16;
                    self.socks[idx].rx[slot].data[..n].copy_from_slice(&payload[..n]);
                    self.socks[idx].rx_n += 1;
                    self.socks[idx].rcv_nxt = self.socks[idx].rcv_nxt.wrapping_add(n as u32);
                    let _ = self.tcp_emit(stack, idx, F_ACK, self.socks[idx].snd_nxt, &[]);
                } else {
                    // Receive queue full: hold rcv_nxt and advertise wnd=0 backpressure.
                    let _ = self.tcp_emit(stack, idx, F_ACK, self.socks[idx].snd_nxt, &[]);
                }
            } else if !payload.is_empty() {
                let _ = self.tcp_emit(stack, idx, F_ACK, self.socks[idx].snd_nxt, &[]);
            }
            if (flags & F_FIN) != 0 && seq.wrapping_add(payload.len() as u32) == self.socks[idx].rcv_nxt {
                self.socks[idx].rcv_nxt = self.socks[idx].rcv_nxt.wrapping_add(1);
                self.socks[idx].eof = true;
                match self.socks[idx].state {
                    S_ESTAB => {
                        self.socks[idx].state = S_CLOSE_WAIT;
                    }
                    S_FIN_WAIT_1 => {
                        self.socks[idx].state = S_CLOSING;
                        self.socks[idx].retries = 0;
                        self.socks[idx].retrans_at = uptime_ms().saturating_add(250);
                    }
                    S_FIN_WAIT_2 => {
                        self.socks[idx].state = S_TIME_WAIT;
                        self.socks[idx].retrans_at = uptime_ms().saturating_add(200);
                    }
                    _ => {}
                }
                let _ = self.tcp_emit(stack, idx, F_ACK, self.socks[idx].snd_nxt, &[]);
            }
        }
    }

    fn tcp_queue_tx(&mut self, stack: &mut NetStack, idx: usize, data: &[u8]) -> Result<usize, i64> {
        if self.socks[idx].state != S_ESTAB && self.socks[idx].state != S_CLOSE_WAIT {
            return Err(E_PIPE);
        }
        if self.socks[idx].shut_wr {
            return Err(E_PIPE);
        }
        let mut off = 0usize;
        while off < data.len() {
            if self.socks[idx].tx_n as usize >= NF_TCP_Q {
                break;
            }
            let in_flight = self.socks[idx].snd_nxt.wrapping_sub(self.socks[idx].snd_una) as usize;
            let peer_wnd = self.socks[idx].peer_wnd as usize;
            if in_flight >= peer_wnd {
                if in_flight == 0 && peer_wnd == 0 {
                    // Emit zero-window probe ACK to elicit a window update from peer.
                    let probe_seq = self.socks[idx].snd_nxt.wrapping_sub(1);
                    let _ = self.tcp_emit(stack, idx, F_ACK, probe_seq, &[]);
                }
                break;
            }
            let n = (data.len() - off).min(NF_TCP_PAY).min(peer_wnd - in_flight);
            if n == 0 {
                break;
            }
            let seq = self.socks[idx].snd_nxt;
            let slot = ((self.socks[idx].tx_head as usize) + (self.socks[idx].tx_n as usize)) % NF_TCP_Q;
            self.socks[idx].tx[slot].seq = seq;
            self.socks[idx].tx[slot].len = n as u16;
            self.socks[idx].tx[slot].data[..n].copy_from_slice(&data[off..off + n]);
            self.socks[idx].tx_n += 1;
            self.socks[idx].snd_nxt = seq.wrapping_add(n as u32);
            self.socks[idx].retrans_at = uptime_ms().saturating_add(250);
            if !self.tcp_emit(stack, idx, F_PSH | F_ACK, seq, &data[off..off + n]) {
                return Err(E_IO);
            }
            off += n;
        }
        if off == 0 {
            Err(E_AGAIN)
        } else {
            Ok(off)
        }
    }

    fn retransmit(&mut self, stack: &mut NetStack) {
        let now = uptime_ms();
        for i in 0..NF_SOCKS {
            if !self.socks[i].used {
                continue;
            }
            let st = self.socks[i].state;
            if st == S_TIME_WAIT && now >= self.socks[i].retrans_at {
                self.free_sock(i);
                continue;
            }
            if st == S_FIN_WAIT_2 && self.socks[i].owner == INTERNAL_OWNER && now >= self.socks[i].retrans_at {
                self.free_sock(i);
                continue;
            }
            if now < self.socks[i].retrans_at {
                continue;
            }
            if st == S_SYN_SENT {
                if self.socks[i].retries >= 6 {
                    self.socks[i].failed = true;
                    continue;
                }
                self.socks[i].retries += 1;
                self.socks[i].retrans_at = now.saturating_add(250);
                self.stats.tcp_retrans = self.stats.tcp_retrans.saturating_add(1);
                let seq = self.socks[i].snd_una;
                let _ = self.tcp_emit(stack, i, F_SYN, seq, &[]);
            } else if st == S_SYN_RCVD {
                if self.socks[i].retries >= 6 {
                    self.free_sock(i);
                    continue;
                }
                self.socks[i].retries += 1;
                self.socks[i].retrans_at = now.saturating_add(250);
                self.stats.tcp_retrans = self.stats.tcp_retrans.saturating_add(1);
                let seq = self.socks[i].snd_una;
                let _ = self.tcp_emit(stack, i, F_SYN | F_ACK, seq, &[]);
            } else if self.socks[i].tx_n > 0 && (st == S_ESTAB || st == S_CLOSE_WAIT || st == S_FIN_WAIT_1) {
                if self.socks[i].retries >= 6 {
                    if self.socks[i].owner == INTERNAL_OWNER {
                        self.free_sock(i);
                    } else {
                        self.socks[i].failed = true;
                    }
                    continue;
                }
                self.socks[i].retries += 1;
                self.socks[i].retrans_at = now.saturating_add(250);
                self.stats.tcp_retrans = self.stats.tcp_retrans.saturating_add(1);
                let h = self.socks[i].tx_head as usize;
                let seq = self.socks[i].tx[h].seq;
                let n = self.socks[i].tx[h].len as usize;
                let mut tmp = [0u8; NF_TCP_PAY];
                tmp[..n].copy_from_slice(&self.socks[i].tx[h].data[..n]);
                let _ = self.tcp_emit(stack, i, F_PSH | F_ACK, seq, &tmp[..n]);
            } else if (st == S_FIN_WAIT_1 || st == S_CLOSING || st == S_LAST_ACK)
                && self.socks[i].tx_n == 0
                && self.socks[i].snd_una != self.socks[i].snd_nxt
            {
                if self.socks[i].retries >= 6 {
                    if self.socks[i].owner == INTERNAL_OWNER {
                        self.free_sock(i);
                    } else {
                        self.socks[i].failed = true;
                    }
                    continue;
                }
                self.socks[i].retries += 1;
                self.socks[i].retrans_at = now.saturating_add(250);
                self.stats.tcp_retrans = self.stats.tcp_retrans.saturating_add(1);
                let fseq = self.socks[i].snd_nxt.wrapping_sub(1);
                let _ = self.tcp_emit(stack, i, F_FIN | F_ACK, fseq, &[]);
            }
        }

        for i in 0..NF_ARP_PEND {
            if !self.arp_pend[i].used {
                continue;
            }
            if now >= self.arp_pend[i].deadline {
                self.arp_pend[i].used = false;
                let widx = self.arp_pend[i].waiter_idx;
                self.arp_pend[i].waiter_idx = u8::MAX;
                if widx != u8::MAX {
                    let wi = widx as usize;
                    if wi < NF_WAITERS && self.waiters[wi].used && self.waiters[wi].kind == W_ARP_TX {
                        self.settle(wi, E_TIMEOUT, &[]);
                    }
                }
            } else if now >= self.arp_pend[i].next_arp_at {
                self.arp_pend[i].retries = self.arp_pend[i].retries.saturating_add(1);
                self.arp_pend[i].next_arp_at = now.saturating_add(250);
                stack.send_arp_request(self.arp_pend[i].hop);
            }
        }
    }

    fn abort_http(&mut self) {
        if !self.http.active {
            return;
        }
        let si = self.http.sock as usize;
        let wi = self.http.waiter as usize;
        self.http.active = false;
        self.http.sock = u8::MAX;
        self.http.waiter = u8::MAX;
        if wi < NF_WAITERS && self.waiters[wi].used && self.waiters[wi].kind == W_HTTP {
            self.settle(wi, E_TIMEOUT, &[]);
        }
        if si < NF_SOCKS && self.socks[si].used {
            self.free_sock(si);
        }
    }

    fn complete_http_ok(&mut self, wi: usize) {
        let n = self.http.rx_len as usize;
        let shm = self.waiters[wi].shm;
        if shm != CAP_NONE && n > 0 {
            if let Ok(sz) = shm_validate(shm, 0, 1, NET_SHM_MAX_TRANSFER, true) {
                let wr = n.min(sz as usize);
                if wr > 0 {
                    let _ = shm_write(shm, 0, &self.http.rx[..wr]);
                }
            }
        }
        let mut out = [0u8; 48];
        out[0..4].copy_from_slice(&(n as u32).to_le_bytes());
        let prev = n.min(44);
        out[4..4 + prev].copy_from_slice(&self.http.rx[..prev]);
        self.settle(wi, E_OK, &out[..4 + prev]);
    }

    #[inline(never)]
    fn pump_http(&mut self, stack: &mut NetStack) {
        if !self.http.active {
            return;
        }
        let si = self.http.sock as usize;
        let wi = self.http.waiter as usize;
        if si >= NF_SOCKS || !self.socks[si].used || wi >= NF_WAITERS || !self.waiters[wi].used {
            self.abort_http();
            return;
        }
        if self.socks[si].failed {
            self.settle(wi, E_IO, &[]);
            self.http.active = false;
            self.free_sock(si);
            return;
        }
        if !self.http.sent_req && self.socks[si].state == S_ESTAB {
            let rlen = self.http.req_len as usize;
            let mut req_buf = [0u8; 128];
            req_buf[..rlen].copy_from_slice(&self.http.req[..rlen]);
            match self.tcp_queue_tx(stack, si, &req_buf[..rlen]) {
                Ok(_) => {
                    self.http.sent_req = true;
                    self.drain(stack);
                }
                Err(E_AGAIN) => {}
                Err(e) => {
                    self.settle(wi, e, &[]);
                    self.http.active = false;
                    self.free_sock(si);
                    return;
                }
            }
        }
        while self.socks[si].rx_n > 0 {
            let h = self.socks[si].rx_head as usize;
            let seg_len = self.socks[si].rx[h].len as usize;
            let space = self.http.rx.len().saturating_sub(self.http.rx_len as usize);
            let copy_n = seg_len.min(space);
            if copy_n > 0 {
                let dst_at = self.http.rx_len as usize;
                self.http.rx[dst_at..dst_at + copy_n].copy_from_slice(&self.socks[si].rx[h].data[..copy_n]);
                self.http.rx_len = (dst_at + copy_n) as u16;
            }
            self.socks[si].rx_head = ((h + 1) % NF_TCP_Q) as u8;
            self.socks[si].rx_n -= 1;
        }
        if self.socks[si].eof && self.socks[si].rx_n == 0 {
            if self.http.rx_len > 0 {
                self.complete_http_ok(wi);
            } else {
                self.settle(wi, E_TIMEOUT, &[]);
            }
            self.http.active = false;
            self.free_sock(si);
        }
    }

    fn reap(&mut self) {
        let now = uptime_ms();
        if now < self.next_reap {
            return;
        }
        self.next_reap = now.saturating_add(200);
        for wi in 0..NF_WAITERS {
            if self.waiters[wi].used
                && self.waiters[wi].owner != 0
                && self.waiters[wi].owner != INTERNAL_OWNER
                && !pid_alive(self.waiters[wi].owner)
            {
                self.stats.dead_pid_reclaims = self.stats.dead_pid_reclaims.saturating_add(1);
                self.clear_arp_pend_for_waiter(wi as u8);
                let is_http = self.waiters[wi].kind == W_HTTP
                    && self.http.active
                    && self.http.waiter == wi as u8;
                self.settle(wi, E_PIPE, &[]);
                if is_http {
                    self.abort_http();
                }
            }
        }
        for i in 0..NF_SOCKS {
            if self.socks[i].used
                && self.socks[i].owner != INTERNAL_OWNER
                && !pid_alive(self.socks[i].owner)
            {
                self.stats.dead_pid_reclaims = self.stats.dead_pid_reclaims.saturating_add(1);
                self.free_sock(i);
            }
        }
    }

    fn finish_waiters(&mut self, stack: &mut NetStack) {
        let now = uptime_ms();
        for wi in 0..NF_WAITERS {
            if !self.waiters[wi].used {
                continue;
            }
            let kind = self.waiters[wi].kind;
            let deadline = self.waiters[wi].deadline;
            if kind == W_HTTP {
                if now >= deadline {
                    if self.http.active && self.http.waiter == wi as u8 && self.http.rx_len > 0 {
                        self.complete_http_ok(wi);
                    }
                    self.abort_http();
                }
                continue;
            }
            if kind == W_PING || kind == W_UDP_ECHO {
                if now >= deadline {
                    self.settle(wi, E_TIMEOUT, &[]);
                }
                continue;
            }
            let sock = self.waiters[wi].sock as usize;
            if sock >= NF_SOCKS || !self.socks[sock].used || self.socks[sock].failed {
                self.clear_arp_pend_for_waiter(wi as u8);
                self.settle(wi, E_PIPE, &[]);
                continue;
            }
            if kind == W_ARP_TX {
                if now >= deadline {
                    self.clear_arp_pend_for_waiter(wi as u8);
                    self.settle(wi, E_TIMEOUT, &[]);
                }
                continue;
            }
            let ready = match kind {
                W_UDP | W_UDP_SHM => self.socks[sock].u_n > 0,
                W_ACCEPT => self.socks[sock].child_n > 0,
                W_CONNECT => self.socks[sock].state == S_ESTAB || self.socks[sock].failed,
                W_TCP_RX => self.socks[sock].rx_n > 0 || self.socks[sock].eof,
                W_POLL => self.events(sock) & self.waiters[wi].want != 0,
                _ => false,
            };
            if ready {
                self.complete_ready(stack, wi);
            } else if now >= deadline {
                self.settle(wi, E_TIMEOUT, &[]);
            }
        }
    }

    fn events(&self, idx: usize) -> u32 {
        let s = &self.socks[idx];
        let mut ev = 0u32;
        if s.proto == NET_PROTO_UDP && s.u_n > 0 {
            ev |= NET_EV_READABLE;
        }
        if s.proto == NET_PROTO_TCP && (s.rx_n > 0 || s.eof) {
            ev |= NET_EV_READABLE;
        }
        if s.eof {
            ev |= NET_EV_EOF;
        }
        if s.failed {
            ev |= NET_EV_ERR;
        }
        if s.state == S_ESTAB && (s.tx_n as usize) < NF_TCP_Q && !s.shut_wr {
            ev |= NET_EV_WRITABLE;
        }
        if s.state == S_LISTEN && s.child_n > 0 {
            ev |= NET_EV_ACCEPT;
        }
        if s.state == S_ESTAB {
            ev |= NET_EV_CONNECTED;
        }
        ev
    }

    fn settle(&mut self, wi: usize, err: i64, data: &[u8]) {
        if !self.waiters[wi].used {
            return;
        }
        let reply = self.waiters[wi].reply;
        let shm = self.waiters[wi].shm;
        self.waiters[wi].used = false;
        self.waiters[wi].shm = CAP_NONE;
        if err != E_OK {
            reply_err(reply, err);
        } else {
            let rep = IpcMsg::from_bytes(0, data);
            reply_now(reply, &rep);
            let _ = rep;
        }
        drop_cap(shm);
    }

    fn complete_ready(&mut self, stack: &mut NetStack, wi: usize) {
        let sock = self.waiters[wi].sock as usize;
        let kind = self.waiters[wi].kind;
        match kind {
            W_UDP => {
                if let Some(item) = self.udp_pop(sock) {
                    let mut out = [0u8; 48];
                    out[0..4].copy_from_slice(&item.src_ip);
                    out[4..6].copy_from_slice(&item.src_port.to_be_bytes());
                    let n = (item.len as usize).min(42);
                    out[6..6 + n].copy_from_slice(&item.data[..n]);
                    self.settle(wi, E_OK, &out[..6 + n]);
                }
            }
            W_UDP_SHM => {
                let shm = self.waiters[wi].shm;
                let off = self.waiters[wi].off;
                let maxl = self.waiters[wi].maxl as usize;
                if self.socks[sock].u_n > 0 {
                    let h = self.socks[sock].u_head as usize;
                    let item = self.socks[sock].uq[h];
                    let n = (item.len as usize).min(maxl);
                    let rc = shm_write(shm, off, &item.data[..n]);
                    if let Err(e) = rc {
                        self.settle(wi, e, &[]);
                    } else {
                        let _ = self.udp_pop(sock);
                        let mut out = [0u8; 14];
                        out[0..4].copy_from_slice(&item.src_ip);
                        out[4..6].copy_from_slice(&item.src_port.to_be_bytes());
                        out[6..10].copy_from_slice(&(n as u32).to_le_bytes());
                        out[10..14].copy_from_slice(&(item.len as u32).to_le_bytes());
                        self.settle(wi, E_OK, &out);
                    }
                }
            }
            W_ACCEPT => self.complete_accept(wi),
            W_CONNECT => {
                if self.socks[sock].state == S_ESTAB {
                    self.settle(wi, E_OK, &[]);
                } else {
                    self.settle(wi, E_IO, &[]);
                }
            }
            W_TCP_RX => self.complete_tcp_rx(stack, wi),
            W_POLL => {
                let ev = self.events(sock) & self.waiters[wi].want;
                self.settle(wi, E_OK, &ev.to_le_bytes());
            }
            _ => self.settle(wi, E_INVAL, &[]),
        }
    }

    fn complete_accept(&mut self, wi: usize) {
        let parent = self.waiters[wi].sock as usize;
        if self.socks[parent].child_n == 0 {
            return;
        }
        let child = self.socks[parent].child[0];
        let mut kept = [0u8; NF_BACKLOG];
        let mut n = 0u8;
        for i in 1..self.socks[parent].child_n as usize {
            kept[n as usize] = self.socks[parent].child[i];
            n += 1;
        }
        self.socks[parent].child = kept;
        self.socks[parent].child_n = n;
        let ci = child as usize;
        // Only an established child is returned. A SYN-received child stays queued.
        if self.socks[ci].state != S_ESTAB && self.socks[ci].state != S_CLOSE_WAIT {
            let slot = self.socks[parent].child_n as usize;
            if slot < NF_BACKLOG {
                self.socks[parent].child[slot] = child;
                self.socks[parent].child_n += 1;
            }
            return;
        }
        self.socks[ci].has_parent = false;
        let h = handle_of(ci, self.socks[ci].gen);
        let mut out = [0u8; 14];
        out[0..8].copy_from_slice(&h.to_le_bytes());
        out[8..12].copy_from_slice(&self.socks[ci].peer_ip);
        out[12..14].copy_from_slice(&self.socks[ci].peer_port.to_be_bytes());
        self.settle(wi, E_OK, &out);
    }

    fn complete_tcp_rx(&mut self, stack: &mut NetStack, wi: usize) {
        let sock = self.waiters[wi].sock as usize;
        let shm = self.waiters[wi].shm;
        let off = self.waiters[wi].off;
        let maxl = self.waiters[wi].maxl as usize;
        if self.socks[sock].rx_n == 0 {
            self.settle(wi, E_OK, &0u32.to_le_bytes());
            return;
        }
        if let Err(e) = shm_validate(shm, off, maxl as u32, NET_SHM_MAX_TRANSFER, true) {
            self.settle(wi, e, &[]);
            return;
        }
        let va = shm_map(shm, 0, SHM_MAP_READ | SHM_MAP_WRITE);
        if va <= 0 {
            self.settle(wi, if va == 0 { E_PERM } else { va }, &[]);
            return;
        }
        let was_full = (self.socks[sock].rx_n as usize) >= NF_TCP_Q;
        let mut copied = 0usize;
        while copied < maxl && self.socks[sock].rx_n > 0 {
            let h = self.socks[sock].rx_head as usize;
            let avail = self.socks[sock].rx[h].len as usize;
            let n = avail.min(maxl - copied);
            unsafe {
                core::ptr::copy_nonoverlapping(
                    self.socks[sock].rx[h].data.as_ptr(),
                    (va as usize + off as usize + copied) as *mut u8,
                    n,
                );
            }
            copied += n;
            if n == avail {
                self.socks[sock].rx_head = ((h + 1) % NF_TCP_Q) as u8;
                self.socks[sock].rx_n -= 1;
            } else {
                let left = avail - n;
                let item = &mut self.socks[sock].rx[h];
                item.data.copy_within(n..n + left, 0);
                item.len = left as u16;
                item.seq = item.seq.wrapping_add(n as u32);
            }
        }
        let _ = shm_unmap(va as usize);
        if was_full
            && (self.socks[sock].rx_n as usize) < NF_TCP_Q
            && matches!(self.socks[sock].state, S_ESTAB | S_CLOSE_WAIT | S_FIN_WAIT_1 | S_FIN_WAIT_2)
        {
            // Window opened from 0 -> notify peer immediately so flow control resumes cleanly.
            let _ = self.tcp_emit(stack, sock, F_ACK, self.socks[sock].snd_nxt, &[]);
            self.drain(stack);
        }
        self.settle(wi, E_OK, &(copied as u32).to_le_bytes());
    }

    fn park_ext(
        &mut self,
        owner: u32,
        reply: u32,
        sock: usize,
        kind: u8,
        timeout_ms: u64,
        shm: u32,
        off: u32,
        maxl: u32,
        want: u32,
        aux: u64,
    ) -> Option<usize> {
        for (wi, w) in self.waiters.iter_mut().enumerate() {
            if !w.used {
                *w = Waiter::empty();
                w.used = true;
                w.owner = owner;
                w.reply = reply;
                w.sock = if sock < NF_SOCKS { sock as u8 } else { u8::MAX };
                w.kind = kind;
                w.deadline = uptime_ms().saturating_add(timeout_ms.min(8_000));
                w.shm = shm;
                w.off = off;
                w.maxl = maxl;
                w.want = want;
                w.aux = aux;
                return Some(wi);
            }
        }
        None
    }

    fn park(&mut self, owner: u32, reply: u32, sock: usize, kind: u8, timeout_ms: u64, shm: u32, off: u32, maxl: u32, want: u32) -> bool {
        self.park_ext(owner, reply, sock, kind, timeout_ms, shm, off, maxl, want, 0).is_some()
    }

    #[inline(never)]
    fn pump(&mut self, stack: &mut NetStack) -> usize {
        self.reap();
        self.retransmit(stack);
        self.drain(stack);
        let mut frame = [0u8; 1518];
        let mut rx_cnt = 0usize;
        for _ in 0..16 {
            let n = net_rx(stack.net_cap, &mut frame);
            if n < 14 {
                break;
            }
            rx_cnt += 1;
            self.on_frame(stack, &frame[..n as usize]);
            self.stats.rx_frames = self.stats.rx_frames.saturating_add(1);
            self.drain(stack);
        }
        self.pump_http(stack);
        self.finish_waiters(stack);
        rx_cnt
    }

    fn on_frame(&mut self, stack: &mut NetStack, frame: &[u8]) {
        if frame.len() < 14 {
            return;
        }
        let et = u16::from_be_bytes([frame[12], frame[13]]);
        if et == ETH_TYPE_ARP {
            if let Some((sip, smac)) = stack.handle_arp(frame) {
                self.flush_arp(stack, sip, smac);
            }
            return;
        }
        if et != ETH_TYPE_IPV4 || frame.len() < 34 {
            self.stats.bad_packets = self.stats.bad_packets.saturating_add(1);
            return;
        }
        let ihl = ((frame[14] & 0x0f) as usize) * 4;
        if ihl < 20 || frame.len() < 14 + ihl {
            self.stats.bad_packets = self.stats.bad_packets.saturating_add(1);
            return;
        }
        if internet_checksum(&frame[14..14 + ihl]) != 0 {
            self.stats.bad_packets = self.stats.bad_packets.saturating_add(1);
            return;
        }
        let total = u16::from_be_bytes([frame[16], frame[17]]) as usize;
        if total < ihl || 14 + total > frame.len() + 4 {
            // allow a few bytes of NIC padding, but not a length past the buffer
            if total < ihl || 14 + ihl > frame.len() {
                self.stats.bad_packets = self.stats.bad_packets.saturating_add(1);
                return;
            }
        }
        let mut dst = [0u8; 4];
        let mut src = [0u8; 4];
        dst.copy_from_slice(&frame[30..34]);
        src.copy_from_slice(&frame[26..30]);
        if dst != stack.ip {
            return;
        }
        let end = (14 + total).min(frame.len());
        let l4 = &frame[14 + ihl..end];
        match frame[23] {
            IP_PROTO_UDP => self.input_l4(stack, src, dst, IP_PROTO_UDP, l4),
            IP_PROTO_TCP => self.input_l4(stack, src, dst, IP_PROTO_TCP, l4),
            IP_PROTO_ICMP => {
                if l4.len() >= 8 && l4[0] == 0 {
                    let id = u16::from_be_bytes([l4[4], l4[5]]);
                    let seq = u16::from_be_bytes([l4[6], l4[7]]);
                    if id == 0x5654 {
                        let now = uptime_ms();
                        for wi in 0..NF_WAITERS {
                            if self.waiters[wi].used && self.waiters[wi].kind == W_PING {
                                let want_seq = (self.waiters[wi].aux & 0xffff) as u16;
                                if want_seq == seq {
                                    let sent_at = self.waiters[wi].aux >> 16;
                                    let rtt = now.saturating_sub(sent_at);
                                    stack.pings_ok = stack.pings_ok.saturating_add(1);
                                    self.settle(wi, E_OK, &rtt.to_le_bytes());
                                    break;
                                }
                            }
                        }
                    }
                } else if l4.len() >= 8 && l4[0] == 8 {
                    let mut smac = [0u8; 6];
                    smac.copy_from_slice(&frame[6..12]);
                    let mut icmp = [0u8; 64];
                    let n = l4.len().min(64);
                    icmp[..n].copy_from_slice(&l4[..n]);
                    icmp[0] = 0;
                    icmp[2] = 0;
                    icmp[3] = 0;
                    let c = internet_checksum(&icmp[..n]);
                    icmp[2..4].copy_from_slice(&c.to_be_bytes());
                    let (ok, reset) = stack.send_ipv4_recover(smac, src, IP_PROTO_ICMP, &icmp[..n]);
                    if reset {
                        self.stats.nic_resets = self.stats.nic_resets.saturating_add(1);
                    }
                    let _ = ok;
                }
            }
            _ => {}
        }
    }
}

fn nf_selftest_bad_packet(nf: &mut Nf, stack: &mut NetStack) {
    let mut ip = [0u8; 48];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&28u16.to_be_bytes());
    ip[8] = 64;
    ip[9] = IP_PROTO_UDP;
    ip[12..16].copy_from_slice(&[10, 9, 0, 9]);
    ip[16..20].copy_from_slice(&stack.ip);
    let c = internet_checksum(&ip[..20]);
    ip[10..12].copy_from_slice(&c.to_be_bytes());
    ip[20..22].copy_from_slice(&9u16.to_be_bytes());
    ip[22..24].copy_from_slice(&9u16.to_be_bytes());
    ip[24..26].copy_from_slice(&8u16.to_be_bytes());
    ip[26] = 0xab;
    ip[27] = 0xcd;
    let before = nf.stats.bad_packets;
    nf.input_l4(stack, [10, 9, 0, 9], stack.ip, IP_PROTO_UDP, &ip[20..28]);
    if nf.stats.bad_packets > before {
        print("[svc:net] PASS drop_bad_checksum\n");
    } else {
        print("[svc:net] FAIL drop_bad_checksum\n");
    }
}

fn take_handle(nf: &Nf, idx: usize) -> u64 {
    handle_of(idx, nf.socks[idx].gen)
}

#[inline(never)]
fn nf_dispatch(nf: &mut Nf, stack: &mut NetStack, req: &IpcMsg, reply_cap: u32) {
    let owner = req.sender_pid;
    let res = nf.dispatch_inner(stack, owner, req, reply_cap);
    if let Err(e) = res {
        // SHM caps are closed inside dispatch_inner. Replying here is the only response.
        reply_err(reply_cap, e);
    }
    nf.drain(stack);
    nf.pump_http(stack);
    nf.finish_waiters(stack);
}

fn push_u8_dec(buf: &mut [u8], pos: &mut usize, v: u8) {
    if v >= 100 && *pos < buf.len() {
        buf[*pos] = b'0' + (v / 100);
        *pos += 1;
    }
    if v >= 10 && *pos < buf.len() {
        buf[*pos] = b'0' + ((v / 10) % 10);
        *pos += 1;
    }
    if *pos < buf.len() {
        buf[*pos] = b'0' + (v % 10);
        *pos += 1;
    }
}

impl Nf {
    #[inline(never)]
    fn dispatch_inner(&mut self, stack: &mut NetStack, owner: u32, req: &IpcMsg, reply: u32) -> Result<(), i64> {
        if !matches!(
            req.tag,
            NET_OP_TCP_HTTP
                | NET_OP_UDP_SEND_SHM
                | NET_OP_UDP_RECV_SHM
                | NET_OP_TCP_SEND_SHM
                | NET_OP_TCP_RECV_SHM
        ) {
            drop_cap(req.cap);
        }
        match req.tag {
            NET_OP_CAPS => {
                let caps = NetCaps {
                    ipc_inline_max: NET_IPC_INLINE_MAX as u32,
                    eth_mtu: NET_ETH_MTU as u32,
                    udp_max_dgram: NF_UDP_PAY as u32,
                    tcp_mss: NF_TCP_PAY as u32,
                    shm_max_transfer: NET_SHM_MAX_TRANSFER as u32,
                    max_sockets: NF_SOCKS as u32,
                    per_pid_quota: NF_PER_PID as u32,
                    flags: 0b1111,
                };
                let bytes = unsafe {
                    core::slice::from_raw_parts((&caps as *const NetCaps) as *const u8, core::mem::size_of::<NetCaps>())
                };
                let rep = IpcMsg::from_bytes(0, bytes);
                reply_now(reply, &rep);
                Ok(())
            }
            NET_OP_SOCK_STATS => {
                self.stats.active_sockets = self.socks.iter().filter(|s| s.used).count() as u32;
                self.stats.active_waiters = self.waiters.iter().filter(|w| w.used).count() as u32;
                let st = self.stats;
                let bytes = unsafe {
                    core::slice::from_raw_parts((&st as *const NetDaemonStats) as *const u8, core::mem::size_of::<NetDaemonStats>())
                };
                reply_now(reply, &IpcMsg::from_bytes(0, bytes));
                Ok(())
            }
            NET_OP_NIC_RESET => {
                let rc = net_reset(stack.net_cap);
                if rc != E_OK {
                    return Err(rc);
                }
                self.stats.nic_resets = self.stats.nic_resets.saturating_add(1);
                let mut out = [0u8; 8];
                out[0..4].copy_from_slice(&self.stats.nic_resets.to_le_bytes());
                out[4..8].copy_from_slice(&1u32.to_le_bytes());
                reply_now(reply, &IpcMsg::from_bytes(0, &out));
                Ok(())
            }
            NET_OP_PING => {
                if req.len < 6 {
                    return Err(E_INVAL);
                }
                let ip = [req.data[0], req.data[1], req.data[2], req.data[3]];
                let seq = u16::from_le_bytes([req.data[4], req.data[5]]);
                if is_local(stack, ip) {
                    stack.pings_ok = stack.pings_ok.saturating_add(1);
                    reply_now(reply, &IpcMsg::from_bytes(0, &0u64.to_le_bytes()));
                    return Ok(());
                }
                let mut icmp = [0u8; 40];
                icmp[0] = 8;
                icmp[4..6].copy_from_slice(&0x5654u16.to_be_bytes());
                icmp[6..8].copy_from_slice(&seq.to_be_bytes());
                for i in 8..40 {
                    icmp[i] = b'A' + ((i - 8) as u8 % 26);
                }
                let c = internet_checksum(&icmp);
                icmp[2..4].copy_from_slice(&c.to_be_bytes());
                let sent_at = uptime_ms();
                let aux = (sent_at << 16) | (seq as u64);
                let Some(wi) = self.park_ext(owner, reply, usize::MAX, W_PING, 1500, CAP_NONE, 0, 0, 0, aux) else {
                    return Err(E_BUSY);
                };
                match self.send_ipv4_nb(stack, ip, IP_PROTO_ICMP, &icmp, u8::MAX) {
                    Ok(_) => {
                        self.stats.tx_frames = self.stats.tx_frames.saturating_add(1);
                        Ok(())
                    }
                    Err(e) => {
                        self.waiters[wi].used = false;
                        Err(e)
                    }
                }
            }
            NET_OP_UDP_ECHO => {
                if req.len < 6 {
                    return Err(E_INVAL);
                }
                let ip = [req.data[0], req.data[1], req.data[2], req.data[3]];
                let dport = u16::from_be_bytes([req.data[4], req.data[5]]);
                let plen = (req.len as usize).min(48) - 6;
                let payload = &req.data[6..6 + plen];
                let sport = stack.ephemeral_next();
                let src_ip = if ip[0] == 127 { [127, 0, 0, 1] } else { stack.ip };
                let ulen = 8 + plen;
                let mut udp = [0u8; 64];
                udp[0..2].copy_from_slice(&sport.to_be_bytes());
                udp[2..4].copy_from_slice(&dport.to_be_bytes());
                udp[4..6].copy_from_slice(&(ulen as u16).to_be_bytes());
                udp[8..ulen].copy_from_slice(payload);
                let csum = transport_checksum(src_ip, ip, IP_PROTO_UDP, &udp[..ulen]);
                udp[6..8].copy_from_slice(&csum.to_be_bytes());
                let Some(wi) = self.park_ext(owner, reply, usize::MAX, W_UDP_ECHO, 2000, CAP_NONE, 0, 0, 0, sport as u64) else {
                    return Err(E_BUSY);
                };
                match self.send_ipv4_nb(stack, ip, IP_PROTO_UDP, &udp[..ulen], u8::MAX) {
                    Ok(_) => {
                        self.stats.udp_tx = self.stats.udp_tx.saturating_add(1);
                        self.stats.tx_frames = self.stats.tx_frames.saturating_add(1);
                        Ok(())
                    }
                    Err(e) => {
                        self.waiters[wi].used = false;
                        Err(e)
                    }
                }
            }
            NET_OP_TCP_HTTP => {
                if req.len < 6 {
                    drop_cap(req.cap);
                    return Err(E_INVAL);
                }
                if req.cap != CAP_NONE {
                    if let Err(e) = shm_validate(req.cap, 0, 1, NET_SHM_MAX_TRANSFER, true) {
                        drop_cap(req.cap);
                        return Err(e);
                    }
                }
                if self.http.active {
                    drop_cap(req.cap);
                    return Err(E_BUSY);
                }
                let iss = match self.iss_for() {
                    Ok(v) => v,
                    Err(e) => {
                        drop_cap(req.cap);
                        return Err(e);
                    }
                };
                let idx = match self.alloc(INTERNAL_OWNER, NET_PROTO_TCP) {
                    Ok(i) => i,
                    Err(e) => {
                        drop_cap(req.cap);
                        return Err(e);
                    }
                };
                if let Err(e) = self.bind_sock(idx, 0) {
                    self.free_sock(idx);
                    drop_cap(req.cap);
                    return Err(e);
                }
                let ip = [req.data[0], req.data[1], req.data[2], req.data[3]];
                let port = u16::from_be_bytes([req.data[4], req.data[5]]);
                let raw_path = &req.data[6..(req.len as usize).min(48)];
                let path = if raw_path.is_empty() { b"/" as &[u8] } else { raw_path };
                self.http.req = [0u8; 128];
                let mut pos = 0usize;
                let p1 = b"GET ";
                self.http.req[pos..pos + p1.len()].copy_from_slice(p1);
                pos += p1.len();
                let plen = path.len().min(42);
                self.http.req[pos..pos + plen].copy_from_slice(&path[..plen]);
                pos += plen;
                let p2 = b" HTTP/1.0\r\nHost: ";
                self.http.req[pos..pos + p2.len()].copy_from_slice(p2);
                pos += p2.len();
                for j in 0..4 {
                    if j > 0 {
                        self.http.req[pos] = b'.';
                        pos += 1;
                    }
                    push_u8_dec(&mut self.http.req, &mut pos, ip[j]);
                }
                let p3 = b"\r\nConnection: close\r\n\r\n";
                self.http.req[pos..pos + p3.len()].copy_from_slice(p3);
                pos += p3.len();
                self.http.req_len = pos as u16;
                self.http.rx_len = 0;
                self.http.sent_req = false;

                self.socks[idx].peer_ip = ip;
                self.socks[idx].peer_port = port;
                self.socks[idx].state = S_SYN_SENT;
                self.socks[idx].snd_una = iss;
                self.socks[idx].snd_nxt = iss.wrapping_add(1);
                self.socks[idx].peer_wnd = (NF_TCP_Q * NF_TCP_PAY) as u16;
                self.socks[idx].retries = 0;
                self.socks[idx].retrans_at = uptime_ms().saturating_add(250);
                if !self.tcp_emit(stack, idx, F_SYN, iss, &[]) {
                    self.free_sock(idx);
                    drop_cap(req.cap);
                    return Err(E_IO);
                }
                self.drain(stack);
                let Some(wi) = self.park_ext(owner, reply, idx, W_HTTP, 3500, req.cap, 0, 0, 0, 0) else {
                    self.free_sock(idx);
                    drop_cap(req.cap);
                    return Err(E_BUSY);
                };
                self.http.active = true;
                self.http.sock = idx as u8;
                self.http.waiter = wi as u8;
                Ok(())
            }
            NET_OP_SOCK_CREATE => {
                if req.len < 1 {
                    return Err(E_INVAL);
                }
                let proto = req.data[0];
                if proto != NET_PROTO_UDP && proto != NET_PROTO_TCP {
                    return Err(E_INVAL);
                }
                if proto == NET_PROTO_TCP && self.iss_for().is_err() {
                    return Err(E_NOTFOUND);
                }
                let idx = self.alloc(owner, proto)?;
                let h = take_handle(self, idx);
                reply_now(reply, &IpcMsg::from_bytes(0, &h.to_le_bytes()));
                Ok(())
            }
            NET_OP_SOCK_BIND | NET_OP_UDP_BIND => {
                let (idx, port) = if req.tag == NET_OP_UDP_BIND {
                    if req.len < 2 {
                        return Err(E_INVAL);
                    }
                    let port = u16::from_be_bytes([req.data[0], req.data[1]]);
                    let idx = self.alloc(owner, NET_PROTO_UDP)?;
                    (idx, port)
                } else {
                    if req.len < 14 {
                        return Err(E_INVAL);
                    }
                    let h = u64::from_le_bytes(req.data[0..8].try_into().unwrap());
                    let port = u16::from_be_bytes([req.data[12], req.data[13]]);
                    let idx = self.lookup(owner, h)?;
                    if (self.socks[idx].proto == NET_PROTO_TCP && self.socks[idx].state != 0)
                        || self.socks[idx].local_port != 0
                    {
                        return Err(E_INVAL);
                    }
                    (idx, port)
                };
                match self.bind_sock(idx, port) {
                    Ok(bound) => {
                        if req.tag == NET_OP_UDP_BIND {
                            let mut rep = IpcMsg::empty();
                            rep.tag = 0;
                            rep.data[0] = idx as u8;
                            rep.len = 1;
                            reply_now(reply, &rep);
                        } else {
                            reply_now(reply, &IpcMsg::from_bytes(0, &bound.to_be_bytes()));
                        }
                        Ok(())
                    }
                    Err(e) => {
                        if req.tag == NET_OP_UDP_BIND {
                            self.free_sock(idx);
                            print("[svc:net] ubind err ");
                            print_i64(e);
                            print("\n");
                        }
                        Err(e)
                    }
                }
            }
            NET_OP_SOCK_CLOSE | NET_OP_UDP_CLOSE => {
                let idx = if req.tag == NET_OP_UDP_CLOSE {
                    if req.len < 1 {
                        return Err(E_INVAL);
                    }
                    self.lookup_slot(owner, req.data[0])?
                } else {
                    if req.len < 8 {
                        return Err(E_INVAL);
                    }
                    let h = u64::from_le_bytes(req.data[0..8].try_into().unwrap());
                    self.lookup(owner, h)?
                };
                let st = self.socks[idx].state;
                if self.socks[idx].proto == NET_PROTO_TCP
                    && matches!(
                        st,
                        S_ESTAB | S_CLOSE_WAIT | S_FIN_WAIT_1 | S_FIN_WAIT_2 | S_CLOSING | S_LAST_ACK | S_TIME_WAIT
                    )
                {
                    // Hand closing state machine to svc_net so 4-way FIN handshake completes
                    // cleanly without spurious RST, while immediately freeing app handle & quota.
                    self.cancel_sock(idx, E_PIPE);
                    self.socks[idx].owner = INTERNAL_OWNER;
                    self.next_gen = self.next_gen.wrapping_add(1).max(1);
                    self.socks[idx].gen = self.next_gen;
                    self.socks[idx].shut_rd = true;
                    self.socks[idx].rx_n = 0;
                    if (st == S_ESTAB || st == S_CLOSE_WAIT) && !self.socks[idx].shut_wr {
                        let seq = self.socks[idx].snd_nxt;
                        self.socks[idx].shut_wr = true;
                        self.socks[idx].snd_nxt = seq.wrapping_add(1);
                        self.socks[idx].state = if st == S_CLOSE_WAIT { S_LAST_ACK } else { S_FIN_WAIT_1 };
                        self.socks[idx].retries = 0;
                        self.socks[idx].retrans_at = uptime_ms().saturating_add(250);
                        let _ = self.tcp_emit(stack, idx, F_FIN | F_ACK, seq, &[]);
                        self.drain(stack);
                    } else if st == S_FIN_WAIT_2 {
                        self.socks[idx].retrans_at = uptime_ms().saturating_add(1500);
                    }
                } else {
                    self.free_sock(idx);
                }
                reply_now(reply, &IpcMsg::from_bytes(0, &[]));
                Ok(())
            }
            NET_OP_UDP_SENDTO => {
                if req.len < 7 {
                    return Err(E_INVAL);
                }
                let idx = self.lookup_slot(owner, req.data[0])?;
                let ip = [req.data[1], req.data[2], req.data[3], req.data[4]];
                let port = u16::from_be_bytes([req.data[5], req.data[6]]);
                let plen = (req.len as usize).saturating_sub(7).min(NET_UDP_MAX_PAYLOAD);
                let mut payload = [0u8; NET_UDP_MAX_PAYLOAD];
                payload[..plen].copy_from_slice(&req.data[7..7 + plen]);
                self.udp_output_nb(stack, owner, idx, ip, port, &payload[..plen], reply, false)
            }
            NET_OP_UDP_SEND_SHM => {
                if req.len < 22 || req.cap == CAP_NONE {
                    drop_cap(req.cap);
                    return Err(E_INVAL);
                }
                let h = u64::from_le_bytes(req.data[0..8].try_into().unwrap());
                let ip = [req.data[8], req.data[9], req.data[10], req.data[11]];
                let port = u16::from_be_bytes([req.data[12], req.data[13]]);
                let off = u32::from_le_bytes(req.data[14..18].try_into().unwrap());
                let len = u32::from_le_bytes(req.data[18..22].try_into().unwrap());
                let idx = match self.lookup(owner, h) {
                    Ok(i) => i,
                    Err(e) => {
                        drop_cap(req.cap);
                        return Err(e);
                    }
                };
                if (len as usize) > NF_UDP_PAY {
                    drop_cap(req.cap);
                    return Err(E_OVERFLOW);
                }
                let mut payload = [0u8; NF_UDP_PAY];
                if let Err(e) = shm_read(req.cap, off, len, &mut payload[..len as usize]) {
                    drop_cap(req.cap);
                    return Err(e);
                }
                drop_cap(req.cap);
                self.udp_output_nb(stack, owner, idx, ip, port, &payload[..len as usize], reply, true)
            }
            NET_OP_UDP_RECV | NET_OP_UDP_RECV_SHM => {
                let (idx, tmo, shm, off, maxl, kind) = if req.tag == NET_OP_UDP_RECV {
                    if req.len < 3 {
                        return Err(E_INVAL);
                    }
                    let idx = self.lookup_slot(owner, req.data[0])?;
                    let tmo = u16::from_le_bytes([req.data[1], req.data[2]]) as u64;
                    (idx, tmo, CAP_NONE, 0, 0, W_UDP)
                } else {
                    if req.len < 18 || req.cap == CAP_NONE {
                        drop_cap(req.cap);
                        return Err(E_INVAL);
                    }
                    let h = u64::from_le_bytes(req.data[0..8].try_into().unwrap());
                    let off = u32::from_le_bytes(req.data[8..12].try_into().unwrap());
                    let maxl = u32::from_le_bytes(req.data[12..16].try_into().unwrap());
                    let tmo = u16::from_le_bytes([req.data[16], req.data[17]]) as u64;
                    let idx = match self.lookup(owner, h) {
                        Ok(i) => i,
                        Err(e) => {
                            drop_cap(req.cap);
                            return Err(e);
                        }
                    };
                    if self.socks[idx].proto != NET_PROTO_UDP {
                        drop_cap(req.cap);
                        return Err(E_INVAL);
                    }
                    if let Err(e) = shm_validate(req.cap, off, maxl, NF_UDP_PAY, true) {
                        drop_cap(req.cap);
                        return Err(e);
                    }
                    (idx, tmo, req.cap, off, maxl, W_UDP_SHM)
                };
                if self.socks[idx].u_n > 0 {
                    if !self.park(owner, reply, idx, kind, 0, shm, off, maxl, 0) {
                        drop_cap(shm);
                        return Err(E_BUSY);
                    }
                    // complete immediately via finish_waiters after return
                    Ok(())
                } else if !self.park(owner, reply, idx, kind, tmo, shm, off, maxl, 0) {
                    drop_cap(shm);
                    Err(E_BUSY)
                } else {
                    Ok(())
                }
            }
            NET_OP_TCP_LISTEN => {
                if req.len < 9 {
                    return Err(E_INVAL);
                }
                let h = u64::from_le_bytes(req.data[0..8].try_into().unwrap());
                let idx = self.lookup(owner, h)?;
                if self.socks[idx].proto != NET_PROTO_TCP
                    || self.socks[idx].local_port == 0
                    || self.socks[idx].state != 0
                {
                    return Err(E_INVAL);
                }
                self.socks[idx].state = S_LISTEN;
                reply_now(reply, &IpcMsg::from_bytes(0, &[]));
                Ok(())
            }
            NET_OP_TCP_CONNECT => {
                if req.len < 16 {
                    return Err(E_INVAL);
                }
                let h = u64::from_le_bytes(req.data[0..8].try_into().unwrap());
                let ip = [req.data[8], req.data[9], req.data[10], req.data[11]];
                let port = u16::from_be_bytes([req.data[12], req.data[13]]);
                let tmo = u16::from_le_bytes([req.data[14], req.data[15]]) as u64;
                let idx = self.lookup(owner, h)?;
                if self.socks[idx].proto != NET_PROTO_TCP || self.socks[idx].state != 0 {
                    return Err(E_INVAL);
                }
                let iss = self.iss_for()?;
                if self.socks[idx].local_port == 0 {
                    let p = self.bind_sock(idx, 0)?;
                    let _ = p;
                }
                self.socks[idx].peer_ip = ip;
                self.socks[idx].peer_port = port;
                self.socks[idx].state = S_SYN_SENT;
                self.socks[idx].snd_una = iss;
                self.socks[idx].snd_nxt = iss.wrapping_add(1);
                self.socks[idx].peer_wnd = (NF_TCP_Q * NF_TCP_PAY) as u16;
                self.socks[idx].retries = 0;
                self.socks[idx].retrans_at = uptime_ms().saturating_add(250);
                if !self.tcp_emit(stack, idx, F_SYN, iss, &[]) {
                    return Err(E_IO);
                }
                self.drain(stack);
                if self.socks[idx].state == S_ESTAB {
                    reply_now(reply, &IpcMsg::from_bytes(0, &[]));
                    Ok(())
                } else if !self.park(owner, reply, idx, W_CONNECT, tmo, CAP_NONE, 0, 0, 0) {
                    Err(E_BUSY)
                } else {
                    Ok(())
                }
            }
            NET_OP_TCP_ACCEPT => {
                if req.len < 10 {
                    return Err(E_INVAL);
                }
                let h = u64::from_le_bytes(req.data[0..8].try_into().unwrap());
                let tmo = u16::from_le_bytes([req.data[8], req.data[9]]) as u64;
                let idx = self.lookup(owner, h)?;
                if self.socks[idx].state != S_LISTEN {
                    return Err(E_INVAL);
                }
                if !self.park(owner, reply, idx, W_ACCEPT, tmo, CAP_NONE, 0, 0, 0) {
                    return Err(E_BUSY);
                }
                Ok(())
            }
            NET_OP_TCP_SEND_SHM => {
                if req.len < 18 || req.cap == CAP_NONE {
                    drop_cap(req.cap);
                    return Err(E_INVAL);
                }
                let h = u64::from_le_bytes(req.data[0..8].try_into().unwrap());
                let off = u32::from_le_bytes(req.data[8..12].try_into().unwrap());
                let len = u32::from_le_bytes(req.data[12..16].try_into().unwrap());
                let idx = match self.lookup(owner, h) {
                    Ok(i) => i,
                    Err(e) => {
                        drop_cap(req.cap);
                        return Err(e);
                    }
                };
                if self.socks[idx].proto != NET_PROTO_TCP {
                    drop_cap(req.cap);
                    return Err(E_INVAL);
                }
                if (self.socks[idx].state != S_ESTAB && self.socks[idx].state != S_CLOSE_WAIT)
                    || self.socks[idx].shut_wr
                {
                    drop_cap(req.cap);
                    return Err(E_PIPE);
                }
                if let Err(e) = shm_validate(req.cap, off, len, NET_SHM_MAX_TRANSFER, false) {
                    drop_cap(req.cap);
                    return Err(e);
                }
                let va = shm_map(req.cap, 0, SHM_MAP_READ);
                if va <= 0 {
                    drop_cap(req.cap);
                    return Err(if va == 0 { E_PERM } else { va });
                }
                // One MSS per chunk. A larger SHM window is a byte stream, not one datagram.
                let mut left = len as usize;
                let mut at = off as usize;
                let mut sent_total = 0usize;
                let mut send_err: Option<i64> = None;
                while left > 0 {
                    let n = left.min(NF_TCP_PAY);
                    let mut buf = [0u8; NF_TCP_PAY];
                    unsafe {
                        core::ptr::copy_nonoverlapping((va as usize + at) as *const u8, buf.as_mut_ptr(), n);
                    }
                    match self.tcp_queue_tx(stack, idx, &buf[..n]) {
                        Ok(sent) => {
                            sent_total += sent;
                            if sent < n {
                                break;
                            }
                            at += sent;
                            left -= sent;
                        }
                        Err(E_AGAIN) => break,
                        Err(e) => {
                            send_err = Some(e);
                            break;
                        }
                    }
                }
                let _ = shm_unmap(va as usize);
                drop_cap(req.cap);
                if let Some(e) = send_err {
                    if sent_total == 0 {
                        return Err(e);
                    }
                }
                if sent_total == 0 {
                    return Err(E_AGAIN);
                }
                self.drain(stack);
                reply_now(reply, &IpcMsg::from_bytes(0, &(sent_total as u32).to_le_bytes()));
                Ok(())
            }
            NET_OP_TCP_RECV_SHM => {
                if req.len < 18 || req.cap == CAP_NONE {
                    drop_cap(req.cap);
                    return Err(E_INVAL);
                }
                let h = u64::from_le_bytes(req.data[0..8].try_into().unwrap());
                let off = u32::from_le_bytes(req.data[8..12].try_into().unwrap());
                let maxl = u32::from_le_bytes(req.data[12..16].try_into().unwrap());
                let tmo = u16::from_le_bytes([req.data[16], req.data[17]]) as u64;
                let idx = match self.lookup(owner, h) {
                    Ok(i) => i,
                    Err(e) => {
                        drop_cap(req.cap);
                        return Err(e);
                    }
                };
                if self.socks[idx].proto != NET_PROTO_TCP {
                    drop_cap(req.cap);
                    return Err(E_INVAL);
                }
                if let Err(e) = shm_validate(req.cap, off, maxl, NET_SHM_MAX_TRANSFER, true) {
                    drop_cap(req.cap);
                    return Err(e);
                }
                if !self.park(owner, reply, idx, W_TCP_RX, tmo, req.cap, off, maxl, 0) {
                    drop_cap(req.cap);
                    return Err(E_BUSY);
                }
                Ok(())
            }
            NET_OP_TCP_SHUTDOWN => {
                if req.len < 9 {
                    return Err(E_INVAL);
                }
                let h = u64::from_le_bytes(req.data[0..8].try_into().unwrap());
                let how = req.data[8];
                let idx = self.lookup(owner, h)?;
                if how & NET_SHUT_RD != 0 {
                    self.socks[idx].shut_rd = true;
                    self.socks[idx].rx_n = 0;
                }
                if how & NET_SHUT_WR != 0 && !self.socks[idx].shut_wr {
                    let st = self.socks[idx].state;
                    if st == S_ESTAB || st == S_CLOSE_WAIT {
                        let seq = self.socks[idx].snd_nxt;
                        self.socks[idx].shut_wr = true;
                        self.socks[idx].snd_nxt = seq.wrapping_add(1);
                        self.socks[idx].state = if st == S_CLOSE_WAIT { S_LAST_ACK } else { S_FIN_WAIT_1 };
                        self.socks[idx].retries = 0;
                        self.socks[idx].retrans_at = uptime_ms().saturating_add(250);
                        let _ = self.tcp_emit(stack, idx, F_FIN | F_ACK, seq, &[]);
                        self.drain(stack);
                    }
                }
                reply_now(reply, &IpcMsg::from_bytes(0, &[]));
                Ok(())
            }
            NET_OP_SOCK_POLL => {
                if req.len < 14 {
                    return Err(E_INVAL);
                }
                let h = u64::from_le_bytes(req.data[0..8].try_into().unwrap());
                let want = u32::from_le_bytes(req.data[8..12].try_into().unwrap());
                let tmo = u16::from_le_bytes([req.data[12], req.data[13]]) as u64;
                let idx = self.lookup(owner, h)?;
                let ev = self.events(idx) & want;
                if ev != 0 || tmo == 0 {
                    reply_now(reply, &IpcMsg::from_bytes(0, &ev.to_le_bytes()));
                    Ok(())
                } else if !self.park(owner, reply, idx, W_POLL, tmo, CAP_NONE, 0, 0, want) {
                    Err(E_BUSY)
                } else {
                    Ok(())
                }
            }
            NET_OP_SOCK_CANCEL => {
                if req.len < 8 {
                    return Err(E_INVAL);
                }
                let h = u64::from_le_bytes(req.data[0..8].try_into().unwrap());
                let idx = self.lookup(owner, h)?;
                self.cancel_sock(idx, E_AGAIN);
                reply_now(reply, &IpcMsg::from_bytes(0, &[]));
                Ok(())
            }
            _ => Err(E_INVAL),
        }
    }
}
