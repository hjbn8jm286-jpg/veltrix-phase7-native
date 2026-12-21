#![no_std]
#![no_main]

//! Awakening 0.1.0 — Isolated EL0 Userspace TCP/IP Network Service ("veltrix.net").
//! Implements Ethernet II, ARP (with cache), IPv4, ICMP Echo (ping), UDP, and TCP/HTTP client
//! directly over capability-gated VirtIO-Net (`SYS_NET_INFO` / `SYS_NET_TX` / `SYS_NET_RX`).

use libveltrix::*;

const ETH_TYPE_ARP: u16 = 0x0806;
const ETH_TYPE_IPV4: u16 = 0x0800;
const IP_PROTO_ICMP: u8 = 1;
const IP_PROTO_TCP: u8 = 6;
const IP_PROTO_UDP: u8 = 17;

#[derive(Clone, Copy)]
struct ArpEntry {
    valid: bool,
    ip: [u8; 4],
    mac: [u8; 6],
}

impl ArpEntry {
    const fn empty() -> Self {
        Self {
            valid: false,
            ip: [0; 4],
            mac: [0; 6],
        }
    }
}

struct NetStack {
    net_cap: u32,
    mac: [u8; 6],
    ip: [u8; 4],
    gw: [u8; 4],
    mask: [u8; 4],
    arp: [ArpEntry; 8],
    ip_id: u16,
    ephemeral_port: u16,
    pings_ok: u32,
    tcp_ok: u32,
    dgram_rx: u32,
    dgram_tx: u32,
}

impl NetStack {
    #[inline(never)]
    fn new(net_cap: u32, mac: [u8; 6]) -> Self {
        Self {
            net_cap,
            mac,
            ip: [10, 0, 2, 15],
            gw: [10, 0, 2, 2],
            mask: [255, 255, 255, 0],
            arp: [ArpEntry::empty(); 8],
            ip_id: 1,
            ephemeral_port: 49152,
            pings_ok: 0,
            tcp_ok: 0,
            dgram_rx: 0,
            dgram_tx: 0,
        }
    }

    #[inline(never)]
    fn ephemeral_next(&mut self) -> u16 {
        let p = self.ephemeral_port;
        self.ephemeral_port = if self.ephemeral_port >= 65000 {
            49152
        } else {
            self.ephemeral_port + 1
        };
        p
    }

    #[inline(never)]
    fn next_hop(&self, dst: [u8; 4]) -> [u8; 4] {
        for i in 0..4 {
            if (dst[i] & self.mask[i]) != (self.ip[i] & self.mask[i]) {
                return self.gw;
            }
        }
        dst
    }

    #[inline(never)]
    fn arp_lookup(&self, ip: [u8; 4]) -> Option<[u8; 6]> {
        for e in &self.arp {
            if e.valid && e.ip == ip {
                return Some(e.mac);
            }
        }
        None
    }

    #[inline(never)]
    fn arp_insert(&mut self, ip: [u8; 4], mac: [u8; 6]) {
        for e in &mut self.arp {
            if e.valid && e.ip == ip {
                e.mac = mac;
                return;
            }
        }
        for e in &mut self.arp {
            if !e.valid {
                *e = ArpEntry {
                    valid: true,
                    ip,
                    mac,
                };
                return;
            }
        }
        self.arp[0] = ArpEntry {
            valid: true,
            ip,
            mac,
        };
    }

    #[inline(never)]
    fn send_arp_request(&self, target_ip: [u8; 4]) {
        let mut frame = [0u8; 42];
        frame[0..6].copy_from_slice(&[0xff; 6]);
        frame[6..12].copy_from_slice(&self.mac);
        frame[12..14].copy_from_slice(&ETH_TYPE_ARP.to_be_bytes());
        // ARP header: HTYPE=1 (Ethernet), PTYPE=0x0800 (IPv4), HLEN=6, PLEN=4, OPER=1 (request)
        frame[14..16].copy_from_slice(&1u16.to_be_bytes());
        frame[16..18].copy_from_slice(&ETH_TYPE_IPV4.to_be_bytes());
        frame[18] = 6;
        frame[19] = 4;
        frame[20..22].copy_from_slice(&1u16.to_be_bytes());
        frame[22..28].copy_from_slice(&self.mac);
        frame[28..32].copy_from_slice(&self.ip);
        frame[32..38].copy_from_slice(&[0; 6]);
        frame[38..42].copy_from_slice(&target_ip);
        let _ = net_tx(self.net_cap, &frame);
    }

    #[inline(never)]
    fn send_arp_reply(&self, dst_mac: [u8; 6], dst_ip: [u8; 4]) {
        let mut frame = [0u8; 42];
        frame[0..6].copy_from_slice(&dst_mac);
        frame[6..12].copy_from_slice(&self.mac);
        frame[12..14].copy_from_slice(&ETH_TYPE_ARP.to_be_bytes());
        frame[14..16].copy_from_slice(&1u16.to_be_bytes());
        frame[16..18].copy_from_slice(&ETH_TYPE_IPV4.to_be_bytes());
        frame[18] = 6;
        frame[19] = 4;
        frame[20..22].copy_from_slice(&2u16.to_be_bytes()); // reply
        frame[22..28].copy_from_slice(&self.mac);
        frame[28..32].copy_from_slice(&self.ip);
        frame[32..38].copy_from_slice(&dst_mac);
        frame[38..42].copy_from_slice(&dst_ip);
        let _ = net_tx(self.net_cap, &frame);
    }

    #[inline(never)]
    fn handle_arp(&mut self, frame: &[u8]) -> Option<([u8; 4], [u8; 6])> {
        if frame.len() < 42 {
            return None;
        }
        let oper = u16::from_be_bytes([frame[20], frame[21]]);
        let mut smac = [0u8; 6];
        let mut sip = [0u8; 4];
        let mut tip = [0u8; 4];
        smac.copy_from_slice(&frame[22..28]);
        sip.copy_from_slice(&frame[28..32]);
        tip.copy_from_slice(&frame[38..42]);
        self.arp_insert(sip, smac);
        if oper == 1 && tip == self.ip {
            self.send_arp_reply(smac, sip);
        }
        Some((sip, smac))
    }

    #[inline(never)]
    fn send_ipv4(&mut self, dst_mac: [u8; 6], dst_ip: [u8; 4], proto: u8, payload: &[u8]) -> bool {
        let total = 14 + 20 + payload.len();
        if total > 1514 {
            return false;
        }
        let mut frame = [0u8; 1514];
        frame[0..6].copy_from_slice(&dst_mac);
        frame[6..12].copy_from_slice(&self.mac);
        frame[12..14].copy_from_slice(&ETH_TYPE_IPV4.to_be_bytes());

        let ip_len = (20 + payload.len()) as u16;
        let id = self.ip_id;
        self.ip_id = self.ip_id.wrapping_add(1);
        frame[14] = 0x45; // IPv4, IHL=5
        frame[15] = 0;
        frame[16..18].copy_from_slice(&ip_len.to_be_bytes());
        frame[18..20].copy_from_slice(&id.to_be_bytes());
        frame[20..22].copy_from_slice(&0x4000u16.to_be_bytes()); // DF
        frame[22] = 64; // TTL
        frame[23] = proto;
        frame[24..26].copy_from_slice(&[0, 0]);
        frame[26..30].copy_from_slice(&self.ip);
        frame[30..34].copy_from_slice(&dst_ip);
        let csum = internet_checksum(&frame[14..34]);
        frame[24..26].copy_from_slice(&csum.to_be_bytes());
        frame[34..34 + payload.len()].copy_from_slice(payload);

        net_tx(self.net_cap, &frame[..total]) > 0
    }

    #[inline(never)]
    fn send_ipv4_recover(
        &mut self,
        dst_mac: [u8; 6],
        dst_ip: [u8; 4],
        proto: u8,
        payload: &[u8],
    ) -> (bool, bool) {
        if self.send_ipv4(dst_mac, dst_ip, proto, payload) {
            return (true, false);
        }
        if net_reset(self.net_cap) == E_OK {
            let ok = self.send_ipv4(dst_mac, dst_ip, proto, payload);
            return (ok, true);
        }
        (false, false)
    }
}

fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut i = 0usize;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn transport_checksum(src_ip: [u8; 4], dst_ip: [u8; 4], proto: u8, seg: &[u8]) -> u16 {
    let mut sum = 0u32;
    sum += u16::from_be_bytes([src_ip[0], src_ip[1]]) as u32;
    sum += u16::from_be_bytes([src_ip[2], src_ip[3]]) as u32;
    sum += u16::from_be_bytes([dst_ip[0], dst_ip[1]]) as u32;
    sum += u16::from_be_bytes([dst_ip[2], dst_ip[3]]) as u32;
    sum += proto as u32;
    sum += seg.len() as u32;
    let mut i = 0usize;
    while i + 1 < seg.len() {
        sum += u16::from_be_bytes([seg[i], seg[i + 1]]) as u32;
        i += 2;
    }
    if i < seg.len() {
        sum += (seg[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let res = !(sum as u16);
    if res == 0 && proto == IP_PROTO_UDP {
        0xffff
    } else {
        res
    }
}

fn find_net_cap() -> Option<(u32, NetInfo)> {
    for h in 1..32u32 {
        let mut ni = NetInfo::empty();
        if net_info(h, &mut ni) == E_OK {
            return Some((h, ni));
        }
    }
    None
}

fn fmt_ip(ip: [u8; 4], dst: &mut [u8], pos: &mut usize) {
    for i in 0..4 {
        if i > 0 && *pos < dst.len() {
            dst[*pos] = b'.';
            *pos += 1;
        }
        fmt_u64(ip[i] as u64, dst, pos);
    }
}

fn fmt_u64(mut v: u64, dst: &mut [u8], pos: &mut usize) {
    if v == 0 {
        if *pos < dst.len() {
            dst[*pos] = b'0';
            *pos += 1;
        }
        return;
    }
    let mut tmp = [0u8; 20];
    let mut n = 0usize;
    while v > 0 {
        tmp[n] = b'0' + (v % 10) as u8;
        v /= 10;
        n += 1;
    }
    while n > 0 && *pos < dst.len() {
        n -= 1;
        dst[*pos] = tmp[n];
        *pos += 1;
    }
}

fn fmt_str(s: &[u8], dst: &mut [u8], pos: &mut usize) {
    for &b in s {
        if *pos < dst.len() {
            dst[*pos] = b;
            *pos += 1;
        }
    }
}

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start(_a0: u64, _a1: u64) -> ! {
    let Some((net_cap, ni)) = find_net_cap() else {
        print("[svc:net] no VirtIO-Net capability granted — exiting\n");
        exit(1);
    };

    let ep = ep_create();
    if ep <= 0 || svc_register("veltrix.net", ep as u32) != E_OK {
        print("[svc:net] FAIL register veltrix.net\n");
        exit(2);
    }
    let ep_cap = ep as u32;

    let mut stack = NetStack::new(net_cap, ni.mac);
    print("[svc:net] online pid=");
    print_u64(getpid() as u64);
    print(" ip=10.0.2.15 gw=10.0.2.2 nonblock=1\n");
    let Some(nf) = take_network_state() else {
        print("[svc:net] duplicate service initialization\n");
        exit(1);
    };
    nf_selftest_bad_packet(nf, &mut stack);

    let mut req = IpcMsg::empty();
    loop {
        let rx = nf.pump(&mut stack);
        let r = ipc_try_recv(ep_cap, &mut req);
        if r == E_AGAIN {
            if rx == 0 {
                sleep_ms(1);
            }
            continue;
        }
        if r < 0 {
            exit(0);
        }
        let reply_cap = r as u32;
        if reply_cap == 0 {
            if req.cap != CAP_NONE {
                let _ = cap_close(req.cap);
            }
            continue;
        }

        let mut rep = IpcMsg::empty();
        match req.tag {
            NET_OP_INFO => {
                if req.cap != CAP_NONE {
                    let _ = cap_close(req.cap);
                }
                let mut cur = NetInfo::empty();
                let _ = net_info(net_cap, &mut cur);
                let st = nf.stats;
                let mut out = [0u8; 48];
                let mut pos = 0usize;
                fmt_str(b"ip=", &mut out, &mut pos);
                fmt_ip(stack.ip, &mut out, &mut pos);
                fmt_str(b" tx=", &mut out, &mut pos);
                fmt_u64(cur.tx_packets, &mut out, &mut pos);
                fmt_str(b" rx=", &mut out, &mut pos);
                fmt_u64(cur.rx_packets, &mut out, &mut pos);
                fmt_str(b" tcp=", &mut out, &mut pos);
                fmt_u64((stack.tcp_ok + st.tcp_tx_segs) as u64, &mut out, &mut pos);
                fmt_str(b" dg=", &mut out, &mut pos);
                fmt_u64((stack.dgram_tx + st.udp_tx) as u64, &mut out, &mut pos);
                fmt_str(b"/", &mut out, &mut pos);
                fmt_u64((stack.dgram_rx + st.udp_rx) as u64, &mut out, &mut pos);
                rep = IpcMsg::from_bytes(0, &out[..pos]);
            }
            NET_OP_ARP_LIST => {
                if req.cap != CAP_NONE {
                    let _ = cap_close(req.cap);
                }
                let mut out = [0u8; 48];
                let mut pos = 0usize;
                for e in &stack.arp {
                    if e.valid {
                        if pos > 0 {
                            fmt_str(b" ", &mut out, &mut pos);
                        }
                        fmt_ip(e.ip, &mut out, &mut pos);
                    }
                }
                rep = IpcMsg::from_bytes(0, &out[..pos]);
            }
            NET_OP_SET_CFG => {
                if req.cap != CAP_NONE {
                    let _ = cap_close(req.cap);
                }
                if req.len >= 12 {
                    stack.ip.copy_from_slice(&req.data[0..4]);
                    stack.gw.copy_from_slice(&req.data[4..8]);
                    stack.mask.copy_from_slice(&req.data[8..12]);
                    for e in &mut stack.arp {
                        *e = ArpEntry::empty();
                    }
                    rep.tag = 0;
                } else {
                    rep.tag = E_INVAL as u64;
                }
            }
            NET_OP_PING
            | NET_OP_UDP_ECHO
            | NET_OP_TCP_HTTP
            | NET_OP_UDP_BIND
            | NET_OP_UDP_SENDTO
            | NET_OP_UDP_RECV
            | NET_OP_UDP_CLOSE
            | NET_OP_SOCK_CREATE
            | NET_OP_SOCK_BIND
            | NET_OP_SOCK_CLOSE
            | NET_OP_SOCK_POLL
            | NET_OP_SOCK_CANCEL
            | NET_OP_SOCK_STATS
            | NET_OP_UDP_SEND_SHM
            | NET_OP_UDP_RECV_SHM
            | NET_OP_TCP_LISTEN
            | NET_OP_TCP_ACCEPT
            | NET_OP_TCP_CONNECT
            | NET_OP_TCP_SEND_SHM
            | NET_OP_TCP_RECV_SHM
            | NET_OP_TCP_SHUTDOWN
            | NET_OP_NIC_RESET
            | NET_OP_CAPS => {
                nf_dispatch(nf, &mut stack, &req, reply_cap);
                continue;
            }
            _ => {
                if req.cap != CAP_NONE {
                    let _ = cap_close(req.cap);
                }
                rep.tag = E_INVAL as u64;
            }
        }
        let _ = ipc_reply(reply_cap, &rep);
    }
}

include!("svc_net_nf.rs");
