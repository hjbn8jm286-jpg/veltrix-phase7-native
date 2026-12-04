#![no_std]
#![no_main]

//! AURUM IV — SYMBIOSIS Native EL0 System Service (`"veltrix.aurum"`).
//!
//! Real ARM64 EL0 execution inside Veltrix OS microkernel:
//! - Dynamically loaded from `/bin/svc_aurum` by `v_init` (never embedded in kernel).
//! - Exclusively owns `/data/aurum/*` enforced by kernel-verified `svc_vfs` owner-PID ACL.
//! - Real hardware entropy from kernel `VirtIO-RNG` (`VeltrixEntropy`).
//! - Strict separation of V-ID login identity vs independent AURUM Ed25519 + X25519 (HPKE) keys.
//! - Strict 1:1 unique binding state machine + high-entropy `aurum://` private domain + permanent retirement on unbind.
//! - Real RFC 9180 HPKE (`X25519 + HKDF-SHA256 + ChaCha20Poly1305`) + Ed25519 signed envelopes for
//!   both Chat messages and V-Mail Private letters (strictly isolated from public `/data/vmail/*`).
//! - Honest crypto boundary: Full Matrix `vodozemac` Olm Double Ratchet is NOT yet ported to `no_std` EL0
//!   due to std/heap/size budget; EL0 uses real RFC 9180 HPKE + Ed25519 (never plaintext, never mock).
//! - V-Vault independent encrypted persistence (`ns:aurum-iv`, Encrypt-then-MAC SHA256-CTR + HMAC-SHA256)
//!   persisted to VirtIO-Blk `/data/aurum/vault.bin` with reboot recovery verification.
//! - Default-deny per-PID authorization (unauthorized EL0 processes rejected with `E_PERM`).

extern crate alloc;

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use base64ct::{Base64UrlUnpadded, Encoding};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use libveltrix::heap::CoalescingHeap;
use libveltrix::vmail_crypto::{ct_eq_32, hmac_sha256, sha256};
use libveltrix::*;
use libveltrix_fed::hpke::{HpkePublicKey32, HpkeSealedBox, HpkeSecretKey, NativeHpkeEndpoint};
use libveltrix_fed::vos_fed_rng;

#[global_allocator]
static HEAP: CoalescingHeap<{ 384 * 1024 }> = CoalescingHeap::new();

const VAULT_PATH: &str = "/data/aurum/vault.bin";
const VAULT_MAGIC: &[u8; 4] = b"AUV1";
const VAULT_KEY_DOMAIN: &[u8] = b"veltrix.os/aurum-iv/v-vault/ns:aurum-iv/v1";
const ONE_YEAR_SECS: u64 = 365 * 24 * 3600;
const MAX_AUTH_PIDS: usize = 8;

#[derive(Clone)]
struct StoredItem {
    seq: u32,
    kind: String, // "chat" | "letter"
    sender_vid: String,
    domain_id: String,
    body: String,
}

#[derive(Clone)]
struct MemoryItem {
    id: u32,
    title: String,
    body: String,
    created_ms: u64,
}

struct AurumDaemon {
    vfs_ep: Option<u32>,
    log_ep: Option<u32>,
    net_ep: Option<u32>,

    owner_pid: u32,
    authorized_pids: [u32; MAX_AUTH_PIDS],

    initialized: bool,
    v_id: String,
    display_name: String,
    ed25519_sk: [u8; 32],
    hpke_sk: [u8; 32],
    hpke_pk: [u8; 32],

    bound: bool,
    peer_vid: String,
    peer_name: String,
    peer_ed_pk: [u8; 32],
    peer_hpke_pk: [u8; 32],
    domain_id: String,
    domain_alias: String,
    bound_at_ms: u64,
    retired_domains: Vec<String>,

    inbox: Vec<StoredItem>,
    memories: Vec<MemoryItem>,
    next_seq: u32,
    next_mem_id: u32,

    // Counters
    auth_denies: u32,
    vault_persisted: u32,
    hpke_seals: u32,
    hpke_opens: u32,
    net_tx: u32,
    net_rx: u32,
}

impl AurumDaemon {
    fn new(vfs_ep: Option<u32>, log_ep: Option<u32>, net_ep: Option<u32>) -> Self {
        Self {
            vfs_ep,
            log_ep,
            net_ep,
            owner_pid: 0,
            authorized_pids: [0; MAX_AUTH_PIDS],
            initialized: false,
            v_id: String::new(),
            display_name: String::new(),
            ed25519_sk: [0u8; 32],
            hpke_sk: [0u8; 32],
            hpke_pk: [0u8; 32],
            bound: false,
            peer_vid: String::new(),
            peer_name: String::new(),
            peer_ed_pk: [0u8; 32],
            peer_hpke_pk: [0u8; 32],
            domain_id: String::new(),
            domain_alias: String::new(),
            bound_at_ms: 0,
            retired_domains: Vec::new(),
            inbox: Vec::new(),
            memories: Vec::new(),
            next_seq: 1,
            next_mem_id: 1,
            auth_denies: 0,
            vault_persisted: 0,
            hpke_seals: 0,
            hpke_opens: 0,
            net_tx: 0,
            net_rx: 0,
        }
    }

    fn audit(&mut self, level: u8, msg: &str) {
        if self.log_ep.is_none() {
            let cap = svc_lookup("veltrix.log");
            if cap > 0 {
                self.log_ep = Some(cap as u32);
            }
        }
        if let Some(ep) = self.log_ep {
            // Sanitized metadata only: NEVER log keys, plaintexts, subjects, or private content.
            if syslog(ep, level, msg) < 0 {
                let _ = cap_close(ep);
                self.log_ep = None;
            }
        }
    }

    fn ensure_net(&mut self) -> Option<u32> {
        if self.net_ep.is_none() {
            let cap = svc_lookup("veltrix.net");
            if cap > 0 {
                self.net_ep = Some(cap as u32);
            }
        }
        self.net_ep
    }

    fn is_authorized(&self, pid: u32) -> bool {
        if pid == 0 {
            return false;
        }
        if self.owner_pid == pid {
            return true;
        }
        self.authorized_pids.iter().any(|&p| p == pid)
    }

    fn is_shell_or_trusted_cli(pid: u32) -> bool {
        for slot in 0..32usize {
            let mut pi = ProcInfo::empty();
            if sysinfo_proc(slot, &mut pi) == E_OK && pi.pid == pid {
                let nlen = pi.name.iter().position(|&b| b == 0).unwrap_or(pi.name.len());
                let name = &pi.name[..nlen];
                return name == b"v_shell" || name == b"u_aurum";
            }
        }
        false
    }

    fn ed_verifying_key(&self) -> [u8; 32] {
        let sk = SigningKey::from_bytes(&self.ed25519_sk);
        sk.verifying_key().to_bytes()
    }

    fn safety_number(&self) -> String {
        if !self.initialized || !self.bound {
            return String::from("UNBOUND");
        }
        let my_ed = self.ed_verifying_key();
        let mut a = Vec::with_capacity(64);
        a.extend_from_slice(&my_ed);
        a.extend_from_slice(&self.hpke_pk);
        let mut b = Vec::with_capacity(64);
        b.extend_from_slice(&self.peer_ed_pk);
        b.extend_from_slice(&self.peer_hpke_pk);
        let mut material = Vec::with_capacity(140);
        material.extend_from_slice(b"AURUM-SAFETY-V2|");
        if a <= b {
            material.extend_from_slice(&a);
            material.extend_from_slice(&b);
        } else {
            material.extend_from_slice(&b);
            material.extend_from_slice(&a);
        }
        let h = sha256(&material);
        hex_upper(&h[..12])
    }

    fn private_email(&self, handle: &str) -> String {
        if self.domain_id.is_empty() {
            return String::from("unbound");
        }
        let clean: String = handle
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .take(24)
            .collect();
        let user = if clean.is_empty() {
            String::from("user")
        } else {
            clean.to_ascii_lowercase()
        };
        format!("{}@{}.aurum.private", user, self.domain_id)
    }

    // ---- Independent V-Vault Namespace Encrypt-then-MAC Persistence (/data/aurum/vault.bin) ----

    fn vault_seal_bytes(plaintext: &[u8], nonce: &[u8; 16]) -> Vec<u8> {
        let enc_key = hmac_sha256(VAULT_KEY_DOMAIN, b"enc-v1");
        let mac_key = hmac_sha256(VAULT_KEY_DOMAIN, b"mac-v1");
        let mut ct = Vec::with_capacity(plaintext.len());
        let mut blk_idx: u32 = 0;
        let mut off = 0usize;
        while off < plaintext.len() {
            let mut ctr_in = [0u8; 20];
            ctr_in[..16].copy_from_slice(nonce);
            ctr_in[16..20].copy_from_slice(&blk_idx.to_le_bytes());
            let ks = hmac_sha256(&enc_key, &ctr_in);
            let take = (plaintext.len() - off).min(32);
            for i in 0..take {
                ct.push(plaintext[off + i] ^ ks[i]);
            }
            off += take;
            blk_idx += 1;
        }
        let mut mac_in = Vec::with_capacity(4 + 16 + ct.len());
        mac_in.extend_from_slice(VAULT_MAGIC);
        mac_in.extend_from_slice(nonce);
        mac_in.extend_from_slice(&ct);
        let tag = hmac_sha256(&mac_key, &mac_in);

        let mut out = Vec::with_capacity(4 + 16 + 32 + ct.len());
        out.extend_from_slice(VAULT_MAGIC);
        out.extend_from_slice(nonce);
        out.extend_from_slice(&tag);
        out.extend_from_slice(&ct);
        out
    }

    fn vault_open_bytes(blob: &[u8]) -> Option<Vec<u8>> {
        if blob.len() < 52 || &blob[..4] != VAULT_MAGIC {
            return None;
        }
        let nonce: [u8; 16] = blob[4..20].try_into().ok()?;
        let expected_tag: [u8; 32] = blob[20..52].try_into().ok()?;
        let ct = &blob[52..];

        let enc_key = hmac_sha256(VAULT_KEY_DOMAIN, b"enc-v1");
        let mac_key = hmac_sha256(VAULT_KEY_DOMAIN, b"mac-v1");
        let mut mac_in = Vec::with_capacity(4 + 16 + ct.len());
        mac_in.extend_from_slice(VAULT_MAGIC);
        mac_in.extend_from_slice(&nonce);
        mac_in.extend_from_slice(ct);
        let actual_tag = hmac_sha256(&mac_key, &mac_in);
        if !ct_eq_32(&expected_tag, &actual_tag) {
            return None;
        }
        let mut pt = Vec::with_capacity(ct.len());
        let mut blk_idx: u32 = 0;
        let mut off = 0usize;
        while off < ct.len() {
            let mut ctr_in = [0u8; 20];
            ctr_in[..16].copy_from_slice(&nonce);
            ctr_in[16..20].copy_from_slice(&blk_idx.to_le_bytes());
            let ks = hmac_sha256(&enc_key, &ctr_in);
            let take = (ct.len() - off).min(32);
            for i in 0..take {
                pt.push(ct[off + i] ^ ks[i]);
            }
            off += take;
            blk_idx += 1;
        }
        Some(pt)
    }

    fn serialize_state(&self) -> Vec<u8> {
        let mut out = String::new();
        out.push_str(&format!(
            "ID|{}|{}|{}|{}|{}|{}\n",
            if self.initialized { 1 } else { 0 },
            esc(&self.v_id),
            esc(&self.display_name),
            Base64UrlUnpadded::encode_string(&self.ed25519_sk),
            Base64UrlUnpadded::encode_string(&self.hpke_sk),
            Base64UrlUnpadded::encode_string(&self.hpke_pk),
        ));
        out.push_str(&format!(
            "BIND|{}|{}|{}|{}|{}|{}|{}|{}\n",
            if self.bound { 1 } else { 0 },
            esc(&self.peer_vid),
            esc(&self.peer_name),
            Base64UrlUnpadded::encode_string(&self.peer_ed_pk),
            Base64UrlUnpadded::encode_string(&self.peer_hpke_pk),
            esc(&self.domain_id),
            esc(&self.domain_alias),
            self.bound_at_ms,
        ));
        for rd in &self.retired_domains {
            out.push_str(&format!("RET|{}\n", esc(rd)));
        }
        for item in &self.inbox {
            out.push_str(&format!(
                "MSG|{}|{}|{}|{}|{}\n",
                item.seq,
                esc(&item.kind),
                esc(&item.sender_vid),
                esc(&item.domain_id),
                esc(&item.body),
            ));
        }
        for m in &self.memories {
            out.push_str(&format!(
                "MEM|{}|{}|{}|{}\n",
                m.id,
                m.created_ms,
                esc(&m.title),
                esc(&m.body),
            ));
        }
        out.into_bytes()
    }

    fn deserialize_state(&mut self, bytes: &[u8]) {
        let Ok(text) = core::str::from_utf8(bytes) else {
            return;
        };
        for line in text.lines() {
            let parts: Vec<&str> = line.split('|').collect();
            match parts.first().copied() {
                Some("ID") if parts.len() >= 7 => {
                    self.initialized = parts[1] == "1";
                    self.v_id = unesc(parts[2]);
                    self.display_name = unesc(parts[3]);
                    if let Ok(b) = Base64UrlUnpadded::decode_vec(parts[4]) {
                        if b.len() == 32 {
                            self.ed25519_sk.copy_from_slice(&b);
                        }
                    }
                    if let Ok(b) = Base64UrlUnpadded::decode_vec(parts[5]) {
                        if b.len() == 32 {
                            self.hpke_sk.copy_from_slice(&b);
                        }
                    }
                    if let Ok(b) = Base64UrlUnpadded::decode_vec(parts[6]) {
                        if b.len() == 32 {
                            self.hpke_pk.copy_from_slice(&b);
                        }
                    }
                }
                Some("BIND") if parts.len() >= 9 => {
                    self.bound = parts[1] == "1";
                    self.peer_vid = unesc(parts[2]);
                    self.peer_name = unesc(parts[3]);
                    if let Ok(b) = Base64UrlUnpadded::decode_vec(parts[4]) {
                        if b.len() == 32 {
                            self.peer_ed_pk.copy_from_slice(&b);
                        }
                    }
                    if let Ok(b) = Base64UrlUnpadded::decode_vec(parts[5]) {
                        if b.len() == 32 {
                            self.peer_hpke_pk.copy_from_slice(&b);
                        }
                    }
                    self.domain_id = unesc(parts[6]);
                    self.domain_alias = unesc(parts[7]);
                    self.bound_at_ms = parts[8].parse::<u64>().unwrap_or(0);
                }
                Some("RET") if parts.len() >= 2 => {
                    self.retired_domains.push(unesc(parts[1]));
                }
                Some("MSG") if parts.len() >= 6 => {
                    let seq = parts[1].parse::<u32>().unwrap_or(self.next_seq);
                    if seq >= self.next_seq {
                        self.next_seq = seq + 1;
                    }
                    self.inbox.push(StoredItem {
                        seq,
                        kind: unesc(parts[2]),
                        sender_vid: unesc(parts[3]),
                        domain_id: unesc(parts[4]),
                        body: unesc(parts[5]),
                    });
                }
                Some("MEM") if parts.len() >= 5 => {
                    let id = parts[1].parse::<u32>().unwrap_or(self.next_mem_id);
                    if id >= self.next_mem_id {
                        self.next_mem_id = id + 1;
                    }
                    self.memories.push(MemoryItem {
                        id,
                        created_ms: parts[2].parse::<u64>().unwrap_or(0),
                        title: unesc(parts[3]),
                        body: unesc(parts[4]),
                    });
                }
                _ => {}
            }
        }
    }

    fn persist_vault(&mut self) {
        let Some(vfs) = self.vfs_ep else { return };
        let mut nonce = [0u8; 16];
        if vos_fed_rng(&mut nonce).is_err() {
            return;
        }
        let plain = self.serialize_state();
        let sealed = Self::vault_seal_bytes(&plain, &nonce);
        let _ = vfs_unlink(vfs, VAULT_PATH);
        let rc = vfs_write_file(vfs, VAULT_PATH, &sealed);
        if rc >= 0 {
            let _ = vfs_sync(vfs);
            self.vault_persisted += 1;
        }
    }

    fn load_vault(&mut self) {
        let Some(vfs) = self.vfs_ep else { return };
        let Ok((fd, size, _)) = vfs_open(vfs, VAULT_PATH) else {
            return;
        };
        let to_read = (size as usize).min(32 * 1024);
        if to_read == 0 {
            let _ = vfs_close(vfs, fd);
            return;
        }
        let shm_sz = (to_read + 4095) & !4095;
        let shm = shm_create(shm_sz);
        if shm < 0 {
            let _ = vfs_close(vfs, fd);
            return;
        }
        let shm_cap = shm as u32;
        let read_res = vfs_read_shm(vfs, fd, to_read as u32, shm_cap);
        let _ = vfs_close(vfs, fd);
        let Ok(n) = read_res else {
            let _ = cap_close(shm_cap);
            return;
        };
        let va = shm_map(shm_cap, 0, SHM_MAP_READ);
        if va < 0 {
            let _ = cap_close(shm_cap);
            return;
        }
        let n_u = (n as usize).min(to_read);
        let mut buf = vec![0u8; n_u];
        unsafe {
            core::ptr::copy_nonoverlapping(va as usize as *const u8, buf.as_mut_ptr(), n_u);
        }
        let _ = shm_unmap(va as usize);
        let _ = cap_close(shm_cap);

        if let Some(plain) = Self::vault_open_bytes(&buf) {
            self.deserialize_state(&plain);
            self.vault_persisted = 1;
            self.audit(1, "[aurum] vault_loaded_ok");
        } else {
            self.audit(2, "[aurum] vault_mac_invalid");
        }
    }

    // ---- Core Business Handlers ----

    fn op_init_id(&mut self, req: &str) -> Result<String, i64> {
        let parts: Vec<&str> = req.split('|').collect();
        let req_vid = parts.first().copied().unwrap_or("").trim();
        let req_name = parts.get(1).copied().unwrap_or("AURUM User").trim();

        if !self.initialized {
            vos_fed_rng(&mut self.ed25519_sk).map_err(|_| E_IO)?;
            let (sk, pk) = NativeHpkeEndpoint::generate_keypair(vos_fed_rng).map_err(|_| E_IO)?;
            self.hpke_sk.copy_from_slice(&sk.0);
            self.hpke_pk.copy_from_slice(&pk.0);
            self.v_id = if req_vid.is_empty() {
                let mut tag = [0u8; 6];
                vos_fed_rng(&mut tag).map_err(|_| E_IO)?;
                format!("vid:vos:{}", hex_lower(&tag))
            } else {
                req_vid.to_string()
            };
            self.display_name = req_name.to_string();
            self.initialized = true;
            self.persist_vault();
            self.audit(1, "[aurum] identity_initialized");
        }
        let ed_pk = self.ed_verifying_key();
        Ok(format!(
            "ID_OK|{}|{}|{}|{}",
            self.v_id,
            self.display_name,
            Base64UrlUnpadded::encode_string(&ed_pk),
            Base64UrlUnpadded::encode_string(&self.hpke_pk),
        ))
    }

    fn op_bind(&mut self, req: &str) -> Result<String, i64> {
        if !self.initialized {
            return Err(E_INVAL);
        }
        if self.bound {
            self.auth_denies += 1;
            return Err(E_BUSY); // Strict 1:1 unique binding: second peer forbidden!
        }
        // "peer_vid|peer_name|peer_ed_b64|peer_hpke_b64|domain_or_dash"
        let parts: Vec<&str> = req.split('|').collect();
        if parts.len() < 4 {
            return Err(E_INVAL);
        }
        let peer_vid = parts[0].trim();
        let peer_name = parts[1].trim();
        if peer_vid.is_empty() || peer_vid == self.v_id {
            return Err(E_INVAL);
        }
        let ed_vec = Base64UrlUnpadded::decode_vec(parts[2].trim()).map_err(|_| E_INVAL)?;
        let hpke_vec = Base64UrlUnpadded::decode_vec(parts[3].trim()).map_err(|_| E_INVAL)?;
        if ed_vec.len() != 32 || hpke_vec.len() != 32 {
            return Err(E_INVAL);
        }
        let mut peer_ed = [0u8; 32];
        peer_ed.copy_from_slice(&ed_vec);
        // Validate Ed25519 verifying key on curve
        VerifyingKey::from_bytes(&peer_ed).map_err(|_| E_INVAL)?;

        let mut peer_hpke = [0u8; 32];
        peer_hpke.copy_from_slice(&hpke_vec);

        let explicit_domain = parts.get(4).copied().unwrap_or("-").trim();
        let domain_id = if !explicit_domain.is_empty() && explicit_domain != "-" {
            if self.retired_domains.iter().any(|d| d == explicit_domain) {
                self.auth_denies += 1;
                return Err(E_PERM); // Retired domain can NEVER be reused
            }
            explicit_domain.to_string()
        } else {
            let mut dbytes = [0u8; 16];
            vos_fed_rng(&mut dbytes).map_err(|_| E_IO)?;
            hex_lower(&dbytes)
        };

        self.bound = true;
        self.peer_vid = peer_vid.to_string();
        self.peer_name = peer_name.to_string();
        self.peer_ed_pk = peer_ed;
        self.peer_hpke_pk = peer_hpke;
        self.domain_id = domain_id;
        self.domain_alias.clear();
        self.bound_at_ms = uptime_ms();
        self.persist_vault();
        self.audit(1, "[aurum] unique_bind_established");

        Ok(format!(
            "BOUND_OK|aurum://{}|{}|{}|{}",
            self.domain_id,
            self.safety_number(),
            self.private_email(&self.display_name),
            self.private_email(&self.peer_name),
        ))
    }

    fn op_unbind(&mut self) -> Result<String, i64> {
        if !self.bound {
            return Err(E_INVAL);
        }
        let old_domain = self.domain_id.clone();
        self.retired_domains.push(old_domain.clone());
        self.bound = false;
        self.peer_vid.clear();
        self.peer_name.clear();
        self.peer_ed_pk = [0u8; 32];
        self.peer_hpke_pk = [0u8; 32];
        self.domain_id.clear();
        self.domain_alias.clear();
        self.bound_at_ms = 0;
        self.persist_vault();
        self.audit(1, "[aurum] unbound_domain_retired");
        Ok(format!("UNBOUND_OK|retired={}", old_domain))
    }

    fn op_domain_alias(&mut self, alias: &str) -> Result<String, i64> {
        if !self.bound {
            return Err(E_PERM);
        }
        let clean = alias.trim();
        if clean.is_empty() || clean.len() > 32 {
            return Err(E_INVAL);
        }
        self.domain_alias = clean.to_string();
        self.persist_vault();
        Ok(format!("ALIAS_OK|aurum://{}|alias={}", self.domain_id, self.domain_alias))
    }

    fn seal_envelope(&mut self, kind: &str, plaintext: &str) -> Result<String, i64> {
        if !self.initialized || !self.bound {
            self.auth_denies += 1;
            return Err(E_PERM);
        }
        if kind != "chat" && kind != "letter" {
            return Err(E_INVAL);
        }
        let seq = self.next_seq;
        self.next_seq += 1;
        let aad = format!("AURUM1|{}|{}|{}|{}", kind, self.domain_id, self.v_id, seq);
        let sealed = NativeHpkeEndpoint::seal(
            vos_fed_rng,
            &HpkePublicKey32(self.peer_hpke_pk),
            aad.as_bytes(),
            plaintext.as_bytes(),
        )
        .map_err(|_| E_IO)?;

        let enc_b64 = Base64UrlUnpadded::encode_string(&sealed.encapsulated_key);
        let ct_b64 = Base64UrlUnpadded::encode_string(&sealed.ciphertext);

        let mut sig_input = Vec::with_capacity(aad.len() + enc_b64.len() + ct_b64.len() + 2);
        sig_input.extend_from_slice(aad.as_bytes());
        sig_input.push(b'|');
        sig_input.extend_from_slice(enc_b64.as_bytes());
        sig_input.push(b'|');
        sig_input.extend_from_slice(ct_b64.as_bytes());

        let signing_key = SigningKey::from_bytes(&self.ed25519_sk);
        let sig = signing_key.sign(&sig_input);
        let sig_b64 = Base64UrlUnpadded::encode_string(&sig.to_bytes());

        self.hpke_seals += 1;
        Ok(format!("{}|{}|{}|{}", aad, enc_b64, ct_b64, sig_b64))
    }

    fn open_envelope(&mut self, env: &str) -> Result<StoredItem, i64> {
        if !self.initialized || !self.bound {
            self.auth_denies += 1;
            return Err(E_PERM);
        }
        // AURUM1|kind|domain_id|sender_vid|seq|enc_b64|ct_b64|sig_b64
        let parts: Vec<&str> = env.trim().split('|').collect();
        if parts.len() != 8 || parts[0] != "AURUM1" {
            self.auth_denies += 1;
            return Err(E_INVAL);
        }
        let kind = parts[1];
        let domain_id = parts[2];
        let sender_vid = parts[3];
        let seq = parts[4].parse::<u32>().map_err(|_| E_INVAL)?;
        let enc_b64 = parts[5];
        let ct_b64 = parts[6];
        let sig_b64 = parts[7];

        // Strict private domain + unique bound peer enforcement
        if domain_id != self.domain_id || sender_vid != self.peer_vid {
            self.auth_denies += 1;
            return Err(E_PERM);
        }
        if kind != "chat" && kind != "letter" {
            self.auth_denies += 1;
            return Err(E_INVAL);
        }

        let aad = format!("AURUM1|{}|{}|{}|{}", kind, domain_id, sender_vid, seq);
        let mut sig_input = Vec::with_capacity(aad.len() + enc_b64.len() + ct_b64.len() + 2);
        sig_input.extend_from_slice(aad.as_bytes());
        sig_input.push(b'|');
        sig_input.extend_from_slice(enc_b64.as_bytes());
        sig_input.push(b'|');
        sig_input.extend_from_slice(ct_b64.as_bytes());

        let sig_bytes = Base64UrlUnpadded::decode_vec(sig_b64).map_err(|_| {
            self.auth_denies += 1;
            E_PERM
        })?;
        if sig_bytes.len() != 64 {
            self.auth_denies += 1;
            return Err(E_PERM);
        }
        let mut sig_arr = [0u8; 64];
        sig_arr.copy_from_slice(&sig_bytes);
        let sig = Signature::from_bytes(&sig_arr);
        let peer_vk = VerifyingKey::from_bytes(&self.peer_ed_pk).map_err(|_| E_PERM)?;
        if peer_vk.verify(&sig_input, &sig).is_err() {
            self.auth_denies += 1;
            return Err(E_PERM);
        }

        let enc = Base64UrlUnpadded::decode_vec(enc_b64).map_err(|_| E_INVAL)?;
        if enc.len() != 32 {
            return Err(E_INVAL);
        }
        let mut enc_arr = [0u8; 32];
        enc_arr.copy_from_slice(&enc);
        let ciphertext = Base64UrlUnpadded::decode_vec(ct_b64).map_err(|_| E_INVAL)?;
        let sk = HpkeSecretKey(self.hpke_sk);
        let pt = NativeHpkeEndpoint::open(
            &sk,
            aad.as_bytes(),
            &HpkeSealedBox {
                encapsulated_key: enc_arr,
                ciphertext,
            },
        )
        .map_err(|_| {
            self.auth_denies += 1;
            E_PERM
        })?;
        let body = String::from_utf8(pt).map_err(|_| E_INVAL)?;
        let item = StoredItem {
            seq,
            kind: kind.to_string(),
            sender_vid: sender_vid.to_string(),
            domain_id: domain_id.to_string(),
            body,
        };
        self.inbox.push(item.clone());
        self.hpke_opens += 1;
        self.persist_vault();
        Ok(item)
    }

    fn op_net_send(&mut self, req: &str) -> Result<String, i64> {
        // "ip:port|kind|plaintext"
        let parts: Vec<&str> = req.splitn(3, '|').collect();
        if parts.len() != 3 {
            return Err(E_INVAL);
        }
        let (ip, port) = parse_ip_port(parts[0]).ok_or(E_INVAL)?;
        let envelope = self.seal_envelope(parts[1], parts[2])?;
        let net_ep = self.ensure_net().ok_or(E_IO)?;

        let sock = net_sock_create(net_ep, NET_PROTO_UDP)?;
        if let Err(e) = net_sock_bind(net_ep, sock, [0, 0, 0, 0], 0) {
            let _ = net_sock_close(net_ep, sock);
            return Err(e);
        }
        let env_bytes = envelope.as_bytes();
        let shm_sz = (env_bytes.len() + 4095) & !4095;
        let shm = shm_create(shm_sz);
        if shm < 0 {
            let _ = net_sock_close(net_ep, sock);
            return Err(shm);
        }
        let shm_cap = shm as u32;
        let va = shm_map(shm_cap, 0, SHM_MAP_READ | SHM_MAP_WRITE);
        if va < 0 {
            let _ = cap_close(shm_cap);
            let _ = net_sock_close(net_ep, sock);
            return Err(va);
        }
        unsafe {
            core::ptr::copy_nonoverlapping(env_bytes.as_ptr(), va as usize as *mut u8, env_bytes.len());
        }
        let _ = shm_unmap(va as usize);
        let send_res = net_udp_send_shm(net_ep, sock, ip, port, shm_cap, 0, env_bytes.len() as u32);
        let _ = cap_close(shm_cap);
        let _ = net_sock_close(net_ep, sock);
        let sent = send_res?;
        self.net_tx += 1;
        Ok(format!("NET_SENT|bytes={}|kind={}|crypto=HPKE+Ed25519", sent, parts[1]))
    }

    fn op_net_recv(&mut self, req: &str) -> Result<String, i64> {
        // "listen_port|timeout_ms"
        let parts: Vec<&str> = req.split('|').collect();
        let port = parts.first().and_then(|s| s.trim().parse::<u16>().ok()).ok_or(E_INVAL)?;
        let timeout = parts.get(1).and_then(|s| s.trim().parse::<u16>().ok()).unwrap_or(5000);
        let net_ep = self.ensure_net().ok_or(E_IO)?;

        let sock = net_sock_create(net_ep, NET_PROTO_UDP)?;
        if let Err(e) = net_sock_bind(net_ep, sock, [0, 0, 0, 0], port) {
            let _ = net_sock_close(net_ep, sock);
            return Err(e);
        }
        let shm = shm_create(4096);
        if shm < 0 {
            let _ = net_sock_close(net_ep, sock);
            return Err(shm);
        }
        let shm_cap = shm as u32;
        let rx_res = net_udp_recv_shm(net_ep, sock, shm_cap, 0, 1472, timeout);
        let _ = net_sock_close(net_ep, sock);
        let (src_ip, src_port, rlen, _olen) = match rx_res {
            Ok(v) => v,
            Err(e) => {
                let _ = cap_close(shm_cap);
                return Err(e);
            }
        };
        let va = shm_map(shm_cap, 0, SHM_MAP_READ);
        if va < 0 {
            let _ = cap_close(shm_cap);
            return Err(va);
        }
        let n = (rlen as usize).min(1472);
        let mut buf = vec![0u8; n];
        unsafe {
            core::ptr::copy_nonoverlapping(va as usize as *const u8, buf.as_mut_ptr(), n);
        }
        let _ = shm_unmap(va as usize);
        let _ = cap_close(shm_cap);

        let env_str = core::str::from_utf8(&buf).map_err(|_| E_INVAL)?;
        let item = self.open_envelope(env_str)?;
        self.net_rx += 1;
        Ok(format!(
            "NET_RECV|from={}.{}.{}.{}:{}|kind={}|seq={}|sender={}|body={}",
            src_ip[0], src_ip[1], src_ip[2], src_ip[3], src_port,
            item.kind, item.seq, item.sender_vid, item.body
        ))
    }

    fn op_memory_add(&mut self, req: &str) -> Result<String, i64> {
        if !self.initialized {
            return Err(E_INVAL);
        }
        let parts: Vec<&str> = req.splitn(2, '|').collect();
        let title = parts.first().copied().unwrap_or("Untitled").trim();
        let body = parts.get(1).copied().unwrap_or("").trim();
        if body.is_empty() {
            return Err(E_INVAL);
        }
        let id = self.next_mem_id;
        self.next_mem_id += 1;
        self.memories.push(MemoryItem {
            id,
            title: title.to_string(),
            body: body.to_string(),
            created_ms: uptime_ms(),
        });
        self.persist_vault();
        Ok(format!("MEM_OK|id={}|count={}", id, self.memories.len()))
    }

    fn op_book_status(&self) -> String {
        if !self.bound {
            return String::from("BOOK|status=UNBOUND|unlocked=false|personal_export_allowed=true|min_days=365");
        }
        let elapsed_secs = uptime_ms().saturating_sub(self.bound_at_ms) / 1000;
        let remaining = ONE_YEAR_SECS.saturating_sub(elapsed_secs);
        let unlocked = elapsed_secs >= ONE_YEAR_SECS;
        format!(
            "BOOK|status={}|unlocked={}|elapsed_secs={}|remaining_secs={}|personal_export_allowed=true|trusted_clock=vos_monotonic_ns",
            if unlocked { "UNLOCKED" } else { "LOCKED_1YR_GATE" },
            unlocked,
            elapsed_secs,
            remaining,
        )
    }

    fn op_diagnostics(&self) -> String {
        format!(
            "AURUM_SYMBIOSIS_DIAG\n\
             runtime=vos-el0-native-component\n\
             service=veltrix.aurum\n\
             pid={}\n\
             initialized={}\n\
             v_id={}\n\
             bound={}\n\
             domain=aurum://{}\n\
             vmail_private_self={}\n\
             safety_number={}\n\
             crypto_el0=RFC9180-HPKE-X25519-ChaCha20Poly1305+Ed25519\n\
             olm_vodozemac_el0=BLOCKED_NO_STD_PENDING_PORT\n\
             rng_source=VirtIO-RNG-failclosed\n\
             vfs_namespace=/data/aurum/vault.bin(kernel-owner-pid-acl)\n\
             vault_persisted_writes={}\n\
             hpke_seals={}\n\
             hpke_opens={}\n\
             net_tx={}\n\
             net_rx={}\n\
             auth_denies={}\n\
             retired_domains={}\n\
             production_clearance=false",
            getpid(),
            self.initialized,
            self.v_id,
            self.bound,
            if self.domain_id.is_empty() { "unbound" } else { &self.domain_id },
            self.private_email(&self.display_name),
            self.safety_number(),
            self.vault_persisted,
            self.hpke_seals,
            self.hpke_opens,
            self.net_tx,
            self.net_rx,
            self.auth_denies,
            self.retired_domains.len(),
        )
    }

    fn handle_shm_op(&mut self, sender_pid: u32, op: u64, req: &IpcMsg) -> (i64, u32) {
        if !self.is_authorized(sender_pid) {
            self.auth_denies += 1;
            self.audit(2, "[aurum] unauthorized_ipc_denied");
            return (E_PERM, 0);
        }
        if req.cap == 0 || req.len < 8 {
            return (E_INVAL, 0);
        }
        let req_len = u32::from_le_bytes([req.data[0], req.data[1], req.data[2], req.data[3]]) as usize;
        let max_out = u32::from_le_bytes([req.data[4], req.data[5], req.data[6], req.data[7]]) as usize;
        if req_len > AURUM_SHM_MAX || max_out > AURUM_SHM_MAX {
            return (E_INVAL, 0);
        }
        let va = shm_map(req.cap, 0, SHM_MAP_READ | SHM_MAP_WRITE);
        if va < 0 {
            return (va, 0);
        }
        let va_u = va as usize;
        let mut req_buf = vec![0u8; req_len];
        if req_len > 0 {
            unsafe {
                core::ptr::copy_nonoverlapping(va_u as *const u8, req_buf.as_mut_ptr(), req_len);
            }
        }
        let req_str = core::str::from_utf8(&req_buf).unwrap_or("");

        let result: Result<String, i64> = match op {
            AURUM_OP_INIT_ID => self.op_init_id(req_str),
            AURUM_OP_BIND => self.op_bind(req_str),
            AURUM_OP_UNBIND => self.op_unbind(),
            AURUM_OP_DOMAIN_ALIAS => self.op_domain_alias(req_str),
            AURUM_OP_SEAL_MSG => {
                let parts: Vec<&str> = req_str.splitn(2, '|').collect();
                if parts.len() != 2 {
                    Err(E_INVAL)
                } else {
                    self.seal_envelope(parts[0], parts[1])
                }
            }
            AURUM_OP_OPEN_MSG => self.open_envelope(req_str).map(|item| {
                format!("OPEN_OK|kind={}|seq={}|sender={}|body={}", item.kind, item.seq, item.sender_vid, item.body)
            }),
            AURUM_OP_INBOX_LIST => {
                let filter = req_str.trim();
                let mut out = String::new();
                for it in &self.inbox {
                    if !filter.is_empty() && it.kind != filter {
                        continue;
                    }
                    out.push_str(&format!("[{}#{}] {}: {}\n", it.kind, it.seq, it.sender_vid, it.body));
                }
                if out.is_empty() {
                    out.push_str("(empty)");
                }
                Ok(out)
            }
            AURUM_OP_MEMORY_ADD => self.op_memory_add(req_str),
            AURUM_OP_MEMORY_LIST => {
                let mut out = String::new();
                for m in &self.memories {
                    out.push_str(&format!("[MEM#{}] {} :: {}\n", m.id, m.title, m.body));
                }
                if out.is_empty() {
                    out.push_str("(empty)");
                }
                Ok(out)
            }
            AURUM_OP_BOOK_STATUS => Ok(self.op_book_status()),
            AURUM_OP_NET_SEND => self.op_net_send(req_str),
            AURUM_OP_NET_RECV => self.op_net_recv(req_str),
            AURUM_OP_DIAGNOSTICS => Ok(self.op_diagnostics()),
            _ => Err(E_NOSYS),
        };

        let (rc, out_len) = match result {
            Ok(resp) => {
                let b = resp.as_bytes();
                let n = b.len().min(max_out).min(AURUM_SHM_MAX);
                if n > 0 {
                    unsafe {
                        core::ptr::copy_nonoverlapping(b.as_ptr(), va_u as *mut u8, n);
                    }
                }
                (E_OK, n as u32)
            }
            Err(e) => (e, 0),
        };
        let _ = shm_unmap(va_u);
        (rc, out_len)
    }

    fn status_struct(&self) -> AurumStatus {
        let mut msgs = 0u32;
        let mut letters = 0u32;
        for it in &self.inbox {
            if it.kind == "letter" {
                letters += 1;
            } else {
                msgs += 1;
            }
        }
        AurumStatus {
            initialized: self.initialized as u32,
            bound: self.bound as u32,
            msg_count: msgs,
            letter_count: letters,
            memory_count: self.memories.len() as u32,
            auth_denies: self.auth_denies,
            vault_persisted: self.vault_persisted,
            hpke_seals: self.hpke_seals,
            hpke_opens: self.hpke_opens,
            retired_domains: self.retired_domains.len() as u32,
        }
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0xf) as usize] as char);
    }
    s
}

fn hex_upper(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0xf) as usize] as char);
    }
    s
}

fn esc(s: &str) -> String {
    s.replace('%', "%25").replace('|', "%7C").replace('\n', "%0A").replace('\r', "")
}

fn unesc(s: &str) -> String {
    s.replace("%0A", "\n").replace("%7C", "|").replace("%25", "%")
}

fn parse_ip_port(s: &str) -> Option<([u8; 4], u16)> {
    let (ip_s, port_s) = s.trim().split_once(':')?;
    let mut octets = [0u8; 4];
    let mut count = 0usize;
    for part in ip_s.split('.') {
        if count >= 4 {
            return None;
        }
        octets[count] = part.parse::<u8>().ok()?;
        count += 1;
    }
    if count != 4 {
        return None;
    }
    let port = port_s.parse::<u16>().ok()?;
    Some((octets, port))
}

#[no_mangle]
pub extern "C" fn _start() -> ! {
    print("[svc_aurum] starting EL0 service pid=");
    print_u64(getpid() as u64);
    print("\n");

    let vfs_ep = wait_for_service("veltrix.vfs", 3000);
    let log_ep = wait_for_service("veltrix.log", 200);
    let net_ep = wait_for_service("veltrix.net", 200);

    let ep = ep_create();
    if ep < 0 || svc_register(AURUM_SVC_NAME, ep as u32) != E_OK {
        print("[svc_aurum] FATAL: register veltrix.aurum failed\n");
        exit(1);
    }
    let ep_cap = ep as u32;

    let mut daemon = AurumDaemon::new(vfs_ep, log_ep, net_ep);
    daemon.load_vault();
    print("[svc_aurum] online (veltrix.aurum registered, /data/aurum ACL active)\n");

    loop {
        let mut req = IpcMsg::empty();
        let rcap = ipc_recv(ep_cap, &mut req);
        if rcap < 0 {
            exit(2);
        }
        let sender_pid = req.sender_pid;
        let mut rep = IpcMsg::empty();

        match req.tag {
            AURUM_OP_STATUS => {
                let st = daemon.status_struct();
                rep.tag = 0;
                rep.len = AurumStatus::SIZE as u32;
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        (&st as *const AurumStatus) as *const u8,
                        rep.data.as_mut_ptr(),
                        AurumStatus::SIZE,
                    );
                }
            }
            AURUM_OP_CLAIM_OWNER => {
                if AurumDaemon::is_shell_or_trusted_cli(sender_pid) {
                    daemon.owner_pid = sender_pid;
                    rep.tag = 0;
                } else {
                    daemon.auth_denies += 1;
                    rep.tag = E_PERM as u64;
                }
            }
            AURUM_OP_AUTHORIZE_PID => {
                if sender_pid == daemon.owner_pid && req.len >= 4 {
                    let target = u32::from_le_bytes([req.data[0], req.data[1], req.data[2], req.data[3]]);
                    if let Some(slot) = daemon.authorized_pids.iter_mut().find(|p| **p == 0 || **p == target) {
                        *slot = target;
                        rep.tag = 0;
                    } else {
                        rep.tag = E_NOMEM as u64;
                    }
                } else {
                    daemon.auth_denies += 1;
                    rep.tag = E_PERM as u64;
                }
            }
            AURUM_OP_INIT_ID
            | AURUM_OP_BIND
            | AURUM_OP_UNBIND
            | AURUM_OP_DOMAIN_ALIAS
            | AURUM_OP_SEAL_MSG
            | AURUM_OP_OPEN_MSG
            | AURUM_OP_INBOX_LIST
            | AURUM_OP_MEMORY_ADD
            | AURUM_OP_MEMORY_LIST
            | AURUM_OP_BOOK_STATUS
            | AURUM_OP_NET_SEND
            | AURUM_OP_NET_RECV
            | AURUM_OP_DIAGNOSTICS => {
                let (rc, out_len) = daemon.handle_shm_op(sender_pid, req.tag, &req);
                if rc == E_OK {
                    rep.tag = 0;
                    rep.len = 4;
                    rep.data[0..4].copy_from_slice(&out_len.to_le_bytes());
                } else {
                    rep.tag = rc as u64;
                }
            }
            _ => {
                rep.tag = E_NOSYS as u64;
            }
        }
        let _ = ipc_reply(rcap as u32, &rep);
    }
}
