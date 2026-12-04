#![no_std]

//! Veltrix Native kernel <-> userspace ABI (Life 0.0.3, Nexus 0.0.4, Foundation 0.0.5).

// ---- Life 0.0.3 core syscalls ----
pub const SYS_WRITE: u64 = 1;
pub const SYS_EXIT: u64 = 2;
pub const SYS_YIELD: u64 = 3;
pub const SYS_SLEEP_MS: u64 = 4;
pub const SYS_GETPID: u64 = 5;
pub const SYS_GETTID: u64 = 6;
pub const SYS_UPTIME_MS: u64 = 7;
pub const SYS_CONSOLE_READ: u64 = 8;

// ---- Nexus 0.0.4 IPC, capability, and service syscalls ----
pub const SYS_EP_CREATE: u64 = 16;
pub const SYS_IPC_SEND: u64 = 17;
pub const SYS_IPC_RECV: u64 = 18;
pub const SYS_IPC_CALL: u64 = 19;
pub const SYS_IPC_REPLY: u64 = 20;
pub const SYS_CAP_DERIVE: u64 = 21;
pub const SYS_CAP_CLOSE: u64 = 22;
pub const SYS_IPC_TRY_RECV: u64 = 23;
pub const SYS_SVC_REGISTER: u64 = 24;
pub const SYS_SVC_LOOKUP: u64 = 25;

// ---- Foundation 0.0.5 V-SHM syscalls ----
pub const SYS_SHM_CREATE: u64 = 32;
pub const SYS_SHM_MAP: u64 = 33;
pub const SYS_SHM_UNMAP: u64 = 34;
pub const SYS_SHM_INFO: u64 = 35;

// ---- Foundation 0.0.5 VirtIO Block syscalls ----
pub const SYS_BLK_INFO: u64 = 40;
pub const SYS_BLK_READ: u64 = 41;
pub const SYS_BLK_WRITE: u64 = 42;

// ---- Foundation 0.0.5 Process / Loader / Telemetry syscalls ----
pub const SYS_PROC_SPAWN_SHM: u64 = 48;
pub const SYS_PROC_WAIT: u64 = 49;
pub const SYS_PROC_KILL: u64 = 50;
pub const SYS_SYSINFO: u64 = 51;

// ---- Awakening 0.1.0 + Network Foundation 0.1.0 VirtIO Network & Secure RNG syscalls ----
pub const SYS_NET_INFO: u64 = 56;
pub const SYS_NET_TX: u64 = 57;
pub const SYS_NET_RX: u64 = 58;
pub const SYS_NET_RESET: u64 = 59;
pub const SYS_GETRANDOM: u64 = 60;
pub const SYS_RNG_INFO: u64 = 61;

// ---- Standard negative errno values ----
pub const E_OK: i64 = 0;
pub const E_NOSYS: i64 = -1;
pub const E_INVAL: i64 = -2;
pub const E_FAULT: i64 = -3;
pub const E_PERM: i64 = -4;
pub const E_NOMEM: i64 = -5;
pub const E_NOTFOUND: i64 = -6;
pub const E_AGAIN: i64 = -7;
pub const E_PIPE: i64 = -8;
pub const E_EXISTS: i64 = -9;
pub const E_BADCAP: i64 = -10;
pub const E_TIMEOUT: i64 = -11;
pub const E_IO: i64 = -12;
pub const E_NOSPC: i64 = -13;
pub const E_BUSY: i64 = -14;
pub const E_OVERFLOW: i64 = -15;

// ---- Capability rights bitmask ----
pub const RIGHT_SEND: u32 = 1 << 0;
pub const RIGHT_RECV: u32 = 1 << 1;
pub const RIGHT_GRANT: u32 = 1 << 2;
pub const RIGHT_CONSOLE: u32 = 1 << 3;
pub const RIGHT_SVC_REGISTER: u32 = 1 << 4;
pub const RIGHT_SVC_LOOKUP: u32 = 1 << 5;
pub const RIGHT_SHM_READ: u32 = 1 << 6;
pub const RIGHT_SHM_WRITE: u32 = 1 << 7;
pub const RIGHT_BLK_READ: u32 = 1 << 8;
pub const RIGHT_BLK_WRITE: u32 = 1 << 9;
pub const RIGHT_PROC_SPAWN: u32 = 1 << 10;
pub const RIGHT_PROC_MANAGE: u32 = 1 << 11;
pub const RIGHT_NET_RX: u32 = 1 << 12;
pub const RIGHT_NET_TX: u32 = 1 << 13;

pub const RIGHT_ALL: u32 = RIGHT_SEND
    | RIGHT_RECV
    | RIGHT_GRANT
    | RIGHT_CONSOLE
    | RIGHT_SVC_REGISTER
    | RIGHT_SVC_LOOKUP
    | RIGHT_SHM_READ
    | RIGHT_SHM_WRITE
    | RIGHT_BLK_READ
    | RIGHT_BLK_WRITE
    | RIGHT_PROC_SPAWN
    | RIGHT_PROC_MANAGE
    | RIGHT_NET_RX
    | RIGHT_NET_TX;

pub const CAP_NONE: u32 = u32::MAX;

// ---- SHM map flags ----
pub const SHM_MAP_READ: u32 = 1 << 0;
pub const SHM_MAP_WRITE: u32 = 1 << 1;

// ---- Child grant bitmask for SYS_PROC_SPAWN_SHM ----
pub const SPAWN_GRANT_SVC_LOOKUP: u64 = 1 << 0;
pub const SPAWN_GRANT_SVC_REGISTER: u64 = 1 << 1;
pub const SPAWN_GRANT_CONSOLE: u64 = 1 << 2;
pub const SPAWN_GRANT_BLK0_RO: u64 = 1 << 3;
pub const SPAWN_GRANT_BLK1_RW: u64 = 1 << 4;
pub const SPAWN_GRANT_NET0: u64 = 1 << 5;

// ---- SYS_SYSINFO kinds ----
pub const SYSINFO_MEM: u64 = 1;
pub const SYSINFO_PROC: u64 = 2;
pub const SYSINFO_SERVICE: u64 = 3;
pub const SYSINFO_VERSION: u64 = 4;

/// Fixed-size zero-allocation IPC message envelope passed across EL0 <-> EL1.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct IpcMsg {
    /// Application-defined opcode / tag.
    pub tag: u64,
    /// Filled by kernel on receive: sender process ID.
    pub sender_pid: u32,
    /// Filled by kernel on receive: sender thread ID.
    pub sender_tid: u32,
    /// Optional capability handle transferred with message (`CAP_NONE` if none).
    pub cap: u32,
    /// Length of valid bytes in `data` (0..=48).
    pub len: u32,
    /// Inline payload bytes.
    pub data: [u8; 48],
}

impl IpcMsg {
    pub const fn empty() -> Self {
        Self {
            tag: 0,
            sender_pid: 0,
            sender_tid: 0,
            cap: CAP_NONE,
            len: 0,
            data: [0; 48],
        }
    }

    pub fn from_bytes(tag: u64, bytes: &[u8]) -> Self {
        let mut msg = Self::empty();
        msg.tag = tag;
        let n = bytes.len().min(msg.data.len());
        msg.len = n as u32;
        let mut i = 0;
        while i < n {
            msg.data[i] = bytes[i];
            i += 1;
        }
        msg
    }

    pub fn as_bytes(&self) -> &[u8] {
        let n = (self.len as usize).min(self.data.len());
        &self.data[..n]
    }
}

/// Shared memory object metadata returned by `SYS_SHM_INFO`.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct ShmInfo {
    pub size_bytes: u64,
    pub num_pages: u32,
    pub rights: u32,
    pub map_count: u32,
    pub handle_refs: u32,
}

impl ShmInfo {
    pub const fn empty() -> Self {
        Self {
            size_bytes: 0,
            num_pages: 0,
            rights: 0,
            map_count: 0,
            handle_refs: 0,
        }
    }
}

/// Block device metadata returned by `SYS_BLK_INFO`.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct BlkInfo {
    pub capacity_sectors: u64,
    pub sector_size: u32,
    pub read_only: u32,
    pub device_id: u32,
    pub _pad: u32,
}

impl BlkInfo {
    pub const fn empty() -> Self {
        Self {
            capacity_sectors: 0,
            sector_size: 512,
            read_only: 0,
            device_id: 0,
            _pad: 0,
        }
    }
}

/// Live kernel memory statistics returned by `SYS_SYSINFO(SYSINFO_MEM, ...)`.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct MemInfo {
    pub total_pages: u64,
    pub free_pages: u64,
    pub page_size: u64,
    pub shm_objects: u32,
    pub shm_pages: u32,
    pub active_procs: u32,
    pub active_threads: u32,
}

impl MemInfo {
    pub const fn empty() -> Self {
        Self {
            total_pages: 0,
            free_pages: 0,
            page_size: 4096,
            shm_objects: 0,
            shm_pages: 0,
            active_procs: 0,
            active_threads: 0,
        }
    }
}

/// Live process descriptor returned by `SYS_SYSINFO(SYSINFO_PROC, slot, ...)`.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct ProcInfo {
    pub pid: u32,
    pub state: u32, // 0=Empty, 1=Alive, 2=Exited, 3=Faulted
    pub is_kernel: u32,
    pub exit_code: i32,
    pub run_ticks: u64,
    pub name: [u8; 32],
}

impl ProcInfo {
    pub const fn empty() -> Self {
        Self {
            pid: 0,
            state: 0,
            is_kernel: 0,
            exit_code: 0,
            run_ticks: 0,
            name: [0; 32],
        }
    }
}

/// Live service descriptor returned by `SYS_SYSINFO(SYSINFO_SERVICE, slot, ...)`.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct SvcInfo {
    pub used: u32,
    pub owner_pid: u32,
    pub name_len: u32,
    pub _pad: u32,
    pub name: [u8; 32],
}

impl SvcInfo {
    pub const fn empty() -> Self {
        Self {
            used: 0,
            owner_pid: 0,
            name_len: 0,
            _pad: 0,
            name: [0; 32],
        }
    }
}

/// Kernel version descriptor returned by `SYS_SYSINFO(SYSINFO_VERSION, ...)`.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct VersionInfo {
    pub version: [u8; 16],
    pub codename: [u8; 16],
    pub arch: [u8; 16],
}

impl VersionInfo {
    pub const fn empty() -> Self {
        Self {
            version: [0; 16],
            codename: [0; 16],
            arch: [0; 16],
        }
    }
}

// ---- V-FS IPC protocol opcodes (userspace service "veltrix.vfs") ----
pub const VFS_OP_OPEN: u64 = 1;
pub const VFS_OP_READ_SHM: u64 = 2;
pub const VFS_OP_WRITE_SHM: u64 = 3;
pub const VFS_OP_SEEK: u64 = 4;
pub const VFS_OP_CLOSE: u64 = 5;
pub const VFS_OP_LISTDIR: u64 = 6;
pub const VFS_OP_CREATE: u64 = 7;
pub const VFS_OP_UNLINK: u64 = 8;
pub const VFS_OP_MKDIR: u64 = 9;
pub const VFS_OP_STAT: u64 = 10;
pub const VFS_OP_SYNC: u64 = 11;
pub const VFS_OP_VOLUME_INFO: u64 = 12;

pub const VFS_FLAG_FILE: u32 = 1 << 0;
pub const VFS_FLAG_DIR: u32 = 1 << 1;
pub const VFS_FLAG_EXEC: u32 = 1 << 2;
pub const VFS_FLAG_READONLY: u32 = 1 << 3;

// ---- V-Init IPC protocol opcodes (userspace service "veltrix.init") ----
pub const INIT_OP_STATUS: u64 = 1;
pub const INIT_OP_RUN_ELF: u64 = 2;
pub const INIT_OP_SVC_STATE: u64 = 3;
pub const INIT_OP_PING: u64 = 4;
pub const INIT_OP_SPAWN_ELF: u64 = 5;
pub const INIT_OP_WAIT_CHILD: u64 = 6;

// ---- Awakening 0.1.0 VirtIO Network metadata & IPC opcodes ("veltrix.net") ----
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct NetInfo {
    pub mac: [u8; 6],
    pub link_up: u16,
    pub mtu: u32,
    pub tx_packets: u64,
    pub rx_packets: u64,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
}

impl NetInfo {
    pub const fn empty() -> Self {
        Self {
            mac: [0; 6],
            link_up: 0,
            mtu: 1500,
            tx_packets: 0,
            rx_packets: 0,
            tx_bytes: 0,
            rx_bytes: 0,
        }
    }
}

pub const NET_OP_INFO: u64 = 1;       // returns "ip=... mac=... tx=... rx=..."
pub const NET_OP_PING: u64 = 2;       // payload: [ip0, ip1, ip2, ip3, seq_lo, seq_hi] -> reply rtt_ms
pub const NET_OP_UDP_ECHO: u64 = 3;   // payload: [ip0..4, port_be(2), data...] -> reply payload
pub const NET_OP_TCP_HTTP: u64 = 4;   // payload: [ip0..4, port_be(2), path...] -> reply via SHM cap or inline
pub const NET_OP_ARP_LIST: u64 = 5;   // returns ARP cache entries via SHM or inline
pub const NET_OP_SET_CFG: u64 = 6;    // payload: [ip0..4, gw0..4, mask0..4]
// UDP datagram sockets (Phase 4). Honest scope: unreliable datagrams, payload <= 41 bytes inline,
// NOT encrypted, NOT authenticated, NOT SMTP. Receive is serviced only while a UDP_RECV call is pending
// (svc_net is single-threaded and has no background pump).
pub const NET_OP_UDP_BIND: u64 = 7;   // [port_be(2)] -> data[0]=sock id (owner = kernel-verified sender pid)
pub const NET_OP_UDP_SENDTO: u64 = 8; // [sock, ip0..4, port_be(2), payload<=41]; 127.0.0.0/8 or own ip = in-stack loopback
pub const NET_OP_UDP_RECV: u64 = 9;   // [sock, timeout_ms_le(2)] -> [src_ip(4), src_port_be(2), payload<=42]; E_TIMEOUT
pub const NET_OP_UDP_CLOSE: u64 = 10; // [sock]
pub const NET_UDP_MAX_PAYLOAD: usize = 41;

// ---- VOS Network Foundation 0.1.0: Non-blocking, Generation-Hardened Socket, V-SHM & TCP ABI ----
pub const NET_PROTO_UDP: u8 = 1;
pub const NET_PROTO_TCP: u8 = 2;

pub const NET_SHUT_RD: u8 = 1;
pub const NET_SHUT_WR: u8 = 2;
pub const NET_SHUT_RDWR: u8 = 3;

pub const NET_EV_READABLE: u32 = 1 << 0;
pub const NET_EV_WRITABLE: u32 = 1 << 1;
pub const NET_EV_ACCEPT: u32 = 1 << 2;
pub const NET_EV_CONNECTED: u32 = 1 << 3;
pub const NET_EV_EOF: u32 = 1 << 4;
pub const NET_EV_ERR: u32 = 1 << 5;

/// Explicit protocol & buffer capacity boundaries (never conflate SHM size with single-packet UDP MTU).
pub const NET_IPC_INLINE_MAX: usize = 48;
pub const NET_ETH_MTU: usize = 1500;
/// Maximum unfragmented IPv4 UDP datagram payload: 1500 (MTU) - 20 (IPv4) - 8 (UDP).
pub const NET_UDP_MAX_DGRAM_MTU: usize = 1472;
/// Standard IPv4 TCP Maximum Segment Size over 1500-byte Ethernet MTU: 1500 - 20 - 20.
pub const NET_TCP_MSS: usize = 1460;
/// Maximum single V-SHM transfer window per IPC call.
pub const NET_SHM_MAX_TRANSFER: usize = 65536;

/// Generation-hardened socket API opcodes (`handle: u64 = (gen << 8) | slot`).
pub const NET_OP_SOCK_CREATE: u64 = 11;  // [proto: u8] -> [handle: u64]
pub const NET_OP_SOCK_BIND: u64 = 12;    // [handle: u64, ip: 4B, port_be: 2B] -> [bound_port_be: 2B]
pub const NET_OP_SOCK_CLOSE: u64 = 13;   // [handle: u64] -> E_OK
pub const NET_OP_SOCK_POLL: u64 = 14;    // [handle: u64, want_ev: u32, timeout_ms_le: u16] -> [ev: u32]
pub const NET_OP_SOCK_CANCEL: u64 = 15;  // [handle: u64] -> cancels pending waiter(s) on socket
pub const NET_OP_SOCK_STATS: u64 = 16;   // [handle: u64 (0=global)] -> NetDaemonStats (48B)
pub const NET_OP_UDP_SEND_SHM: u64 = 17; // [handle: u64, ip: 4B, port_be: 2B, off: u32, len: u32] + cap=SHM(R)
pub const NET_OP_UDP_RECV_SHM: u64 = 18; // [handle: u64, off: u32, max_len: u32, tmo_le: u16] + cap=SHM(RW) -> [ip:4B, port_be:2B, len:u32, orig_len:u32]
pub const NET_OP_TCP_LISTEN: u64 = 19;   // [handle: u64, backlog: u8] -> E_OK
pub const NET_OP_TCP_ACCEPT: u64 = 20;   // [handle: u64, tmo_le: u16] -> [child_handle: u64, peer_ip: 4B, peer_port_be: 2B]
pub const NET_OP_TCP_CONNECT: u64 = 21;  // [handle: u64, dst_ip: 4B, dst_port_be: 2B, tmo_le: u16] -> E_OK
pub const NET_OP_TCP_SEND_SHM: u64 = 22; // [handle: u64, off: u32, len: u32, tmo_le: u16] + cap=SHM(R) -> [sent: u32]
pub const NET_OP_TCP_RECV_SHM: u64 = 23; // [handle: u64, off: u32, max_len: u32, tmo_le: u16] + cap=SHM(RW) -> [recv: u32]
pub const NET_OP_TCP_SHUTDOWN: u64 = 24; // [handle: u64, how: u8] -> E_OK
pub const NET_OP_NIC_RESET: u64 = 25;    // [] -> [reset_count: u32, link_up: u32]
pub const NET_OP_CAPS: u64 = 26;         // [] -> NetCaps (32B)

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct NetCaps {
    pub ipc_inline_max: u32,
    pub eth_mtu: u32,
    pub udp_max_dgram: u32,
    pub tcp_mss: u32,
    pub shm_max_transfer: u32,
    pub max_sockets: u32,
    pub per_pid_quota: u32,
    pub flags: u32, // bit0=nonblock_loop, bit1=gen_handles, bit2=udp_shm, bit3=tcp_server
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct NetDaemonStats {
    pub active_sockets: u32,
    pub active_waiters: u32,
    pub dead_pid_reclaims: u32,
    pub nic_resets: u32,
    pub rx_frames: u32,
    pub tx_frames: u32,
    pub bad_packets: u32,
    pub udp_rx: u32,
    pub udp_tx: u32,
    pub tcp_rx_segs: u32,
    pub tcp_tx_segs: u32,
    pub tcp_retrans: u32,
}

impl NetDaemonStats {
    pub const fn empty() -> Self {
        Self {
            active_sockets: 0,
            active_waiters: 0,
            dead_pid_reclaims: 0,
            nic_resets: 0,
            rx_frames: 0,
            tx_frames: 0,
            bad_packets: 0,
            udp_rx: 0,
            udp_tx: 0,
            tcp_rx_segs: 0,
            tcp_tx_segs: 0,
            tcp_retrans: 0,
        }
    }
}

// ---- Secure CSPRNG metadata (`SYS_RNG_INFO` / `SYS_GETRANDOM`) ----
pub const RNG_SRC_ARM64_RNDR: u32 = 1 << 0;
pub const RNG_SRC_VIRTIO_RNG: u32 = 1 << 1;

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct RngInfo {
    pub seeded: u32,
    pub hw_sources: u32,
    pub bytes_generated: u64,
    pub reseed_count: u64,
    pub health_failures: u64,
}

impl RngInfo {
    pub const fn empty() -> Self {
        Self {
            seeded: 0,
            hw_sources: 0,
            bytes_generated: 0,
            reseed_count: 0,
            health_failures: 0,
        }
    }
}

// ---- Awakening 0.1.0 System Log & Diagnostics IPC opcodes ("veltrix.log") ----
pub const LOG_LEVEL_INFO: u8 = 1;
pub const LOG_LEVEL_WARN: u8 = 2;
pub const LOG_LEVEL_ERR: u8 = 3;

pub const LOG_OP_WRITE: u64 = 1;      // payload: [level: u8, text...]
pub const LOG_OP_DUMP_SHM: u64 = 2;   // cap=RW SHM -> fills ring log text, returns bytes written
pub const LOG_OP_STATS: u64 = 3;      // returns "entries=... info=... warn=... err=..."
pub const LOG_OP_PERSIST: u64 = 4;    // flushes log ring to /data/var/syslog.log via V-FS

/// Deterministic CRC32 (IEEE 802.3 polynomial 0xEDB88320) shared by host tools & V-FS.
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    let mut i = 0;
    while i < data.len() {
        crc ^= data[i] as u32;
        let mut b = 0;
        while b < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
            b += 1;
        }
        i += 1;
    }
    !crc
}

// ---- V-Mail native EL0 service protocol (userspace service "veltrix.vmail") ----
pub mod vmail_crypto;

pub const VMAIL_MAGIC: [u8; 4] = *b"VML1";
pub const VMAIL_VERSION: u32 = 1;

/// Explicit security/transport mode tags (never conflate local sealed envelopes with network TLS/HPKE).
pub const VMAIL_MODE_LOCAL_SEALED: u32 = 1; // Client-side Encrypt-then-MAC (SHA256-CTR + HMAC-SHA256), blind daemon
pub const VMAIL_MODE_TREATY_HPKE_MLS: u32 = 2; // Client-side HPKE 1:1 (HPKE_X25519_HKDF_SHA256_CHACHA20POLY1305); MLS group still sidecar-only
pub const VMAIL_MODE_SMTP_TRANSPORT: u32 = 3; // Reserved (awaits VirtIO-Net + TCP/IP + TLS)

/// Blind-daemon opaque sealed modes: store/route by header+CRC only; never decrypt.
#[inline]
pub const fn vmail_mode_is_opaque_sealed(mode: u32) -> bool {
    mode == VMAIL_MODE_LOCAL_SEALED || mode == VMAIL_MODE_TREATY_HPKE_MLS
}

pub const VMAIL_OP_STATUS: u64 = 1;
pub const VMAIL_OP_REGISTER_BOX: u64 = 2;
pub const VMAIL_OP_AUTH_BOX: u64 = 3;
pub const VMAIL_OP_SEND_SHM: u64 = 4;
pub const VMAIL_OP_LIST: u64 = 5;
pub const VMAIL_OP_READ_SHM: u64 = 6;
pub const VMAIL_OP_DELETE: u64 = 7;
pub const VMAIL_OP_LOGOUT: u64 = 8;
/// Experimental V-Mail network transport adapter opcodes (Task 7).
/// STRICT POLICY: plaintext UDP/TCP modes ONLY accept synthetic test frames (`VMAIL_SYNTH_MAGIC`)
/// and REFUSE real user mail, credentials, or private keys. TLS / Federation / SMTP return E_NOSYS.
pub const VMAIL_OP_NET_INFO: u64 = 9;          // [] -> VmailNetInfo (24B)
pub const VMAIL_OP_NET_SYNTH_SEND: u64 = 10;   // [transport: u8, ip: 4B, port_be: 2B, len: u32] + cap=SHM(R)
pub const VMAIL_OP_NET_SYNTH_RECV: u64 = 11;   // [transport: u8, port_be: 2B, tmo_le: u16] + cap=SHM(RW) -> [len: u32]

/// Native TLS 1.3 peer-to-peer V-Mail transport opcodes (Task 6).
/// Payload may be `VMAIL_MODE_LOCAL_SEALED` (passphrase EtM) or `VMAIL_MODE_TREATY_HPKE_MLS`
/// (client HPKE 1:1). Transport is authenticated TLS 1.3 via `svc_vmail_net`.
/// Group MLS remains sidecar-only (`E_NOSYS` at V-Mail daemon).
pub const VMAIL_OP_PEER_SEND_SHM: u64 = 12;        // [len: u32] + cap=SHM(R: VmailPeerJobHeader + VML1) -> [job_id: u32]
pub const VMAIL_OP_PEER_OUTBOX_STAT: u64 = 13;     // [] -> 28B [pending, delivered, failed_perm, tls_online, tx_bytes, rx_bytes, tls_rejects]
pub const VMAIL_OP_PEER_QUEUE_PULL: u64 = 14;      // [max_len: u32] + cap=SHM(RW) -> [total_len: u32] (svc_vmail_net ONLY)
pub const VMAIL_OP_PEER_QUEUE_ACK: u64 = 15;       // [job_id: u32, remote_msg_id: u32, bytes_tx: u32] (svc_vmail_net ONLY)
pub const VMAIL_OP_PEER_QUEUE_NACK: u64 = 16;      // [job_id: u32, err_i32: u32, is_tls_reject: u32] (svc_vmail_net ONLY)
pub const VMAIL_OP_PEER_DELIVER_INBOUND: u64 = 17; // [len: u32, bytes_rx: u32] + cap=SHM(R: VML1) -> [msg_id: u32] (svc_vmail_net ONLY)
pub const VMAIL_OP_PEER_OUTBOX_LIST: u64 = 18;     // [idx: u32] -> [job_id, attempts, peer_ip, peer_port, sni_len, sni[..24]]
pub const VMAIL_OP_PEER_TLS_REJECT: u64 = 19;      // [dir: u32, err_i32: u32] (svc_vmail_net ONLY: records TLS rejection metric)

/// Public HPKE key directory (X25519 raw 32-byte public keys only; private keys never accepted).
pub const VMAIL_OP_SET_HPKE_PK: u64 = 20; // session required; data[0..32]=pk -> E_OK
pub const VMAIL_OP_GET_HPKE_PK: u64 = 21; // [name_len:u32][name..] -> [pk:32] (public; no auth)

/// Opaque client-wrapped HPKE secret blob (`VMAIL_SK_WRAP_LEN` bytes). Daemon stores blindly.
pub const VMAIL_OP_SET_SK_WRAP: u64 = 22; // session + SHM(R: wrap) -> E_OK
pub const VMAIL_OP_GET_SK_WRAP: u64 = 23; // session + SHM(RW) -> [len:u32] + wrap bytes

pub const VMAIL_NET_OP_STATUS: u64 = 1;            // [] -> VmailNetDaemonStatus (32B)
pub const VMAIL_NET_OP_FLUSH: u64 = 2;             // [] -> triggers immediate outbox pump
pub const VMAIL_PEER_DEFAULT_PORT: u16 = 7525;

pub const VMAIL_TRANSPORT_LOCAL_OFFLINE: u8 = 0;
pub const VMAIL_TRANSPORT_EXP_UDP: u8 = 1;
pub const VMAIL_TRANSPORT_EXP_TCP: u8 = 2;
pub const VMAIL_TRANSPORT_TLS: u8 = 3;         // Reserved on SYNTH path -> E_NOSYS
pub const VMAIL_TRANSPORT_FEDERATION: u8 = 4;  // Reserved -> E_NOSYS

/// Mandatory magic header for synthetic plaintext transport tests (prevents real user mail over plaintext).
pub const VMAIL_SYNTH_MAGIC: [u8; 8] = *b"VMSYNTH1";

pub const VMAIL_FLAG_SEALED: u32 = 1 << 0;
pub const VMAIL_FLAG_OFFLINE_LOCAL: u32 = 1 << 1;
pub const VMAIL_FLAG_TLS_PEER: u32 = 1 << 2;
pub const VMAIL_MAX_SNI_LEN: usize = 64;

pub const VMAIL_MAX_ID_LEN: usize = 24;
pub const VMAIL_MAX_SUBJECT_LEN: usize = 64;
pub const VMAIL_MAX_BODY_LEN: usize = 2048;
/// ChaCha20-Poly1305 tag overhead for `VMAIL_MODE_TREATY_HPKE_MLS` ciphertext.
pub const VMAIL_HPKE_AEAD_TAG_LEN: usize = 16;
/// Upper bound covers LOCAL_SEALED plaintext and HPKE ciphertext (`plain + AEAD tag`).
pub const VMAIL_MAX_CIPHER_LEN: usize =
    2 + VMAIL_MAX_SUBJECT_LEN + VMAIL_MAX_BODY_LEN + VMAIL_HPKE_AEAD_TAG_LEN;
pub const VMAIL_MAX_ENVELOPE_LEN: usize = VmailEnvelopeHeader::SIZE + VMAIL_MAX_CIPHER_LEN;
/// HPKE encapsulated key length (X25519); stored as `nonce[16] || auth_tag[0..16]`.
pub const VMAIL_HPKE_ENC_LEN: usize = 32;

/// Fixed 136-byte sealed V-Mail envelope header (stored on VFS `/data/vmail/m_XXXX.vml`).
/// `svc_vmail` routes strictly on `sender`/`recipient` and NEVER possesses decryption keys.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct VmailEnvelopeHeader {
    pub magic: [u8; 4],
    pub version: u32,
    pub msg_id: u32,
    pub security_mode: u32,
    pub timestamp_ms: u64,
    pub sender: [u8; VMAIL_MAX_ID_LEN],
    pub recipient: [u8; VMAIL_MAX_ID_LEN],
    pub cipher_len: u32,
    pub flags: u32,
    pub nonce: [u8; 16],
    pub auth_tag: [u8; 32],
    pub envelope_crc32: u32,
    pub _pad: u32,
}

impl VmailEnvelopeHeader {
    pub const SIZE: usize = core::mem::size_of::<Self>();

    pub const fn empty() -> Self {
        Self {
            magic: VMAIL_MAGIC,
            version: VMAIL_VERSION,
            msg_id: 0,
            security_mode: VMAIL_MODE_LOCAL_SEALED,
            timestamp_ms: 0,
            sender: [0; VMAIL_MAX_ID_LEN],
            recipient: [0; VMAIL_MAX_ID_LEN],
            cipher_len: 0,
            flags: VMAIL_FLAG_SEALED | VMAIL_FLAG_OFFLINE_LOCAL,
            nonce: [0; 16],
            auth_tag: [0; 32],
            envelope_crc32: 0,
            _pad: 0,
        }
    }
}

/// Auth / mailbox registration payload transferred via V-SHM to `"veltrix.vmail"`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct VmailAuthPayload {
    pub mailbox: [u8; VMAIL_MAX_ID_LEN],
    pub mailbox_len: u32,
    pub _pad: u32,
    pub token: [u8; 32], // auth_verifier (for REGISTER_BOX) or auth_secret (for AUTH_BOX)
}

impl VmailAuthPayload {
    pub const SIZE: usize = core::mem::size_of::<Self>();

    pub const fn empty() -> Self {
        Self {
            mailbox: [0; VMAIL_MAX_ID_LEN],
            mailbox_len: 0,
            _pad: 0,
            token: [0; 32],
        }
    }
}

/// Live status summary returned inline by `VMAIL_OP_STATUS` (32 bytes, fits in `IpcMsg.data`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct VmailStatus {
    pub msg_count: u32,
    pub box_count: u32,
    pub next_msg_id: u32,
    pub security_mode: u32,
    pub storage_ok: u32,
    pub network_online: u32, // Always 0 on Foundation 0.0.5 (honest local-only boundary)
    pub owner_pid: u32,
    pub _pad: u32,
}

impl VmailStatus {
    pub const SIZE: usize = core::mem::size_of::<Self>();

    pub const fn empty() -> Self {
        Self {
            msg_count: 0,
            box_count: 0,
            next_msg_id: 1,
            security_mode: VMAIL_MODE_LOCAL_SEALED,
            storage_ok: 0,
            network_online: 0,
            owner_pid: 0,
            _pad: 0,
        }
    }
}

/// Header describing a queued or active peer-to-peer V-Mail delivery job over TLS 1.3 (96 bytes).
/// Stored at the beginning of a V-SHM buffer followed immediately by `env_len` bytes of `VML1`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct VmailPeerJobHeader {
    pub job_id: u32,
    pub attempts: u32,
    pub next_retry_ms: u64,
    pub peer_ip: [u8; 4],
    pub peer_port: u16,
    pub sni_len: u16,
    pub env_len: u32,
    pub flags: u32,
    pub sni: [u8; VMAIL_MAX_SNI_LEN],
}

impl VmailPeerJobHeader {
    pub const SIZE: usize = core::mem::size_of::<Self>();
    pub const fn empty() -> Self {
        Self {
            job_id: 0,
            attempts: 0,
            next_retry_ms: 0,
            peer_ip: [0; 4],
            peer_port: 0,
            sni_len: 0,
            env_len: 0,
            flags: 0,
            sni: [0; VMAIL_MAX_SNI_LEN],
        }
    }
}

pub const VMAIL_MAX_PEER_JOB_LEN: usize = VmailPeerJobHeader::SIZE + VMAIL_MAX_ENVELOPE_LEN;

/// Inline 28-byte summary returned by `VMAIL_OP_PEER_OUTBOX_STAT`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct VmailPeerStats {
    pub pending: u32,
    pub delivered: u32,
    pub failed_perm: u32,
    pub tls_online: u32,
    pub tx_bytes: u32,
    pub rx_bytes: u32,
    pub tls_rejects: u32,
}

impl VmailPeerStats {
    pub const SIZE: usize = core::mem::size_of::<Self>();
    pub const fn empty() -> Self {
        Self {
            pending: 0,
            delivered: 0,
            failed_perm: 0,
            tls_online: 0,
            tx_bytes: 0,
            rx_bytes: 0,
            tls_rejects: 0,
        }
    }
}

/// Inline 28-byte status returned by `"veltrix.vmail.net"` (`VMAIL_NET_OP_STATUS`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct VmailNetDaemonStatus {
    pub tls_ready: u32,
    pub listen_port: u32,
    pub tx_ok: u32,
    pub rx_ok: u32,
    pub tls_rejects: u32,
    pub heap_live: u32,
    pub heap_peak: u32,
}

impl VmailNetDaemonStatus {
    pub const SIZE: usize = core::mem::size_of::<Self>();
    pub const fn empty() -> Self {
        Self {
            tls_ready: 0,
            listen_port: 0,
            tx_ok: 0,
            rx_ok: 0,
            tls_rejects: 0,
            heap_live: 0,
            heap_peak: 0,
        }
    }
}

// ---- Phase 6.1 System-Level Federation Service ("veltrix.federation") ----
pub const FED_SVC_NAME: &str = "veltrix.federation";

pub const FED_OP_STATUS: u64 = 1;           // [] -> FedStatus (40B)
pub const FED_OP_CONFIG: u64 = 2;           // SHM(R: text) -> E_OK (ADMIN)
pub const FED_OP_IDENTITY_BIND: u64 = 3;    // SHM(RW: display_name -> JSON/text summary) (ADMIN)
pub const FED_OP_CONTACT_UPSERT: u64 = 4;   // SHM(R: "alias|id|domain|pk_b64") -> E_OK (DIR|ADMIN)
pub const FED_OP_CONTACT_SYNC: u64 = 5;     // SHM(RW: "alias|id|domain") -> pk_b64 (DIR|ADMIN)
pub const FED_OP_SEND_HPKE: u64 = 6;        // SHM(RW: "sec_level|recipient|subject|body" -> status line) (SEND)
pub const FED_OP_POLL_INBOX: u64 = 7;       // SHM(RW: "" -> summary) (RECV)
pub const FED_OP_INBOX_SEARCH: u64 = 8;     // SHM(RW: query -> matching lines with [HPKE E2EE]) (RECV)
pub const FED_OP_FLUSH: u64 = 9;            // SHM(RW: "" -> "sent=... pending=...") (SEND|ADMIN)
pub const FED_OP_GRANT_APP: u64 = 10;       // data[0..4]=pid, data[4..8]=caps, data[8..12]=quota (ADMIN)
pub const FED_OP_REAUTH: u64 = 11;          // SHM(RW) -> re-auth via Ed25519 challenge/verify (ADMIN)
pub const FED_OP_STATS: u64 = 12;           // SHM(RW) -> detailed zero-leak & perf stats text (public/status)
pub const FED_OP_CONTACT_LIST: u64 = 13;    // SHM(RW) -> contact list text (DIR|RECV|SEND|ADMIN)
pub const FED_OP_REVOKE_SELF: u64 = 14;     // SHM(RW) -> revoke bound identity on Federation (ADMIN)
pub const FED_OP_CLAIM_ADMIN: u64 = 15;     // one-time admin bootstrap claim (first caller or v_shell)
// ---- Phase 7 V-Mail Global Mail ops over Federation TLS 1.3 ----
pub const FED_OP_MAIL_BIND: u64 = 16;       // SHM(RW: "email|pw_or_dash" -> "MAIL_BOUND|...") (ADMIN)
pub const FED_OP_MAIL_ROUTE: u64 = 17;      // SHM(RW: "to[|policy[|sec]]" -> "ROUTE|...") (RECV)
pub const FED_OP_MAIL_SEND: u64 = 18;       // SHM(RW: "mode|to|subj|body" -> "SENT|...") (SEND)
pub const FED_OP_MAIL_INBOX: u64 = 19;      // SHM(RW: "[mailbox|q:...]" -> unified inbox lines) (RECV)
pub const FED_OP_MAIL_READ: u64 = 20;       // SHM(RW: "msg_id" -> full decrypted/verified email) (RECV)

/// Per-application Federation capability bitmask (default-deny).
pub const FED_CAP_STATUS: u32 = 1 << 0;
pub const FED_CAP_SEND: u32 = 1 << 1;
pub const FED_CAP_RECV: u32 = 1 << 2;
pub const FED_CAP_DIR: u32 = 1 << 3;
pub const FED_CAP_ADMIN: u32 = 1 << 4;
pub const FED_CAP_ALL: u32 =
    FED_CAP_STATUS | FED_CAP_SEND | FED_CAP_RECV | FED_CAP_DIR | FED_CAP_ADMIN;

/// Explicit message security levels (never mislabel or claim unavailable modes).
pub const FED_SEC_LOCAL: u8 = 1;      // LOCAL (local sealed mailbox)
pub const FED_SEC_TLS: u8 = 2;        // TLS (TLS 1.3 transport only)
pub const FED_SEC_HPKE_E2EE: u8 = 3;  // HPKE E2EE (RFC 9180 X25519/HKDF-SHA256/ChaCha20Poly1305)
pub const FED_SEC_MLS_E2EE: u8 = 4;   // MLS E2EE (UNAVAILABLE / E_NOSYS on VOS EL0)
pub const FED_SEC_STD_CLEAR: u8 = 5;  // STANDARD CLEAR (unencrypted SMTP/IMAP)
pub const FED_SEC_STD_TLS: u8 = 6;    // STANDARD TLS (STARTTLS/TLS + SPF/DKIM/DMARC)

pub const FED_SHM_MAX: usize = 16384;

/// Inline 40-byte status returned by `FED_OP_STATUS` (fits in 48B `IpcMsg.data`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct FedStatus {
    pub online: u32,
    pub bound: u32,
    pub auth_ok: u32,
    pub mls_available: u32, // Always 0 on VOS EL0 (honest E_NOSYS boundary)
    pub contacts: u32,
    pub outbox_pending: u32,
    pub outbox_sent: u32,
    pub inbox_count: u32,
    pub auth_denies: u32,
    pub restarts: u32,
}

impl FedStatus {
    pub const SIZE: usize = core::mem::size_of::<Self>();
    pub const fn empty() -> Self {
        Self {
            online: 0,
            bound: 0,
            auth_ok: 0,
            mls_available: 0,
            contacts: 0,
            outbox_pending: 0,
            outbox_sent: 0,
            inbox_count: 0,
            auth_denies: 0,
            restarts: 0,
        }
    }
}

/// True when a VFS path targets the private `/data/fed` namespace (owned exclusively by `"veltrix.federation"`).
pub fn vfs_path_is_fed_private(path: &[u8]) -> bool {
    let p = if path.len() > 1 && path[path.len() - 1] == b'/' {
        &path[..path.len() - 1]
    } else {
        path
    };
    p == b"/data/fed" || (p.len() > 10 && &p[..10] == b"/data/fed/")
}

// ---- SYMBIOSIS Native AURUM IV System Service ("veltrix.aurum") ----
pub const AURUM_SVC_NAME: &str = "veltrix.aurum";

pub const AURUM_OP_STATUS: u64 = 1;         // [] -> AurumStatus (40B)
pub const AURUM_OP_CLAIM_OWNER: u64 = 2;    // one-time owner bootstrap (v_shell or authorized u_aurum)
pub const AURUM_OP_AUTHORIZE_PID: u64 = 3;  // data[0..4]=pid (OWNER) -> E_OK
pub const AURUM_OP_INIT_ID: u64 = 4;        // SHM(RW: "v_id|display_name" -> identity card)
pub const AURUM_OP_BIND: u64 = 5;           // SHM(RW: "peer_vid|peer_name|peer_ed_b64|peer_hpke_b64|domain_or_dash")
pub const AURUM_OP_UNBIND: u64 = 6;         // SHM(RW: "" -> retired domain summary)
pub const AURUM_OP_DOMAIN_ALIAS: u64 = 7;   // SHM(RW: "alias" -> updated domain info)
pub const AURUM_OP_SEAL_MSG: u64 = 8;       // SHM(RW: "kind|plaintext" -> "AURUM1|..." envelope)
pub const AURUM_OP_OPEN_MSG: u64 = 9;       // SHM(RW: "AURUM1|..." -> verified decrypted record)
pub const AURUM_OP_INBOX_LIST: u64 = 10;    // SHM(RW: "kind_filter" -> decrypted inbox lines)
pub const AURUM_OP_MEMORY_ADD: u64 = 11;    // SHM(RW: "title|body" -> memory entry id)
pub const AURUM_OP_MEMORY_LIST: u64 = 12;   // SHM(RW: "" -> memory entries + exportable text)
pub const AURUM_OP_BOOK_STATUS: u64 = 13;   // SHM(RW: "" -> 1-year LIBER MEMORIAE lock status)
pub const AURUM_OP_NET_SEND: u64 = 14;      // SHM(RW: "ip:port|kind|plaintext" -> sent envelope & bytes)
pub const AURUM_OP_NET_RECV: u64 = 15;      // SHM(RW: "listen_port|timeout_ms" -> verified received payload)
pub const AURUM_OP_DIAGNOSTICS: u64 = 16;   // SHM(RW: "" -> full security & persistence posture)

pub const AURUM_SHM_MAX: usize = 16384;

/// Inline 40-byte status returned by `AURUM_OP_STATUS` (fits in 48B `IpcMsg.data`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct AurumStatus {
    pub initialized: u32,
    pub bound: u32,
    pub msg_count: u32,
    pub letter_count: u32,
    pub memory_count: u32,
    pub auth_denies: u32,
    pub vault_persisted: u32,
    pub hpke_seals: u32,
    pub hpke_opens: u32,
    pub retired_domains: u32,
}

impl AurumStatus {
    pub const SIZE: usize = core::mem::size_of::<Self>();
    pub const fn empty() -> Self {
        Self {
            initialized: 0,
            bound: 0,
            msg_count: 0,
            letter_count: 0,
            memory_count: 0,
            auth_denies: 0,
            vault_persisted: 0,
            hpke_seals: 0,
            hpke_opens: 0,
            retired_domains: 0,
        }
    }
}

/// True when a VFS path targets the private `/data/aurum` namespace (owned exclusively by `"veltrix.aurum"`).
pub fn vfs_path_is_aurum_private(path: &[u8]) -> bool {
    let p = if path.len() > 1 && path[path.len() - 1] == b'/' {
        &path[..path.len() - 1]
    } else {
        path
    };
    p == b"/data/aurum" || (p.len() > 12 && &p[..12] == b"/data/aurum/")
}



