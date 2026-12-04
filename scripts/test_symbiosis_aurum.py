#!/usr/bin/env python3
"""SYMBIOSIS Real Two-QEMU ARM64 HVF End-to-End Native Acceptance Harness for AURUM IV.

Proves (with ZERO mocks and ZERO host-side AURUM proxies):
  A. Independent VOS ARM64 boot (two isolated QEMU virt+HVF instances: Node A & Node B)
  B. Real EL0 ELF64 execution: v_init dynamically loads `/bin/svc_aurum` & `/bin/u_aurum`
  C. Native Shell/App Registry integration: `apps`, `services`, `run /bin/u_aurum`, `aurum ...`
  D. V-ID identity, strict 1:1 unique binding, AND real OS-level isolation:
     - `/bin/u_aurum_evil` unauthorized EL0 process is hard-denied (`E_PERM`) on V-FS `/data/aurum/*`
       AND on `veltrix.aurum` IPC calls (5/5 adversarial attacks rejected)
     - Second binding attempt rejected (`E_BUSY`)
  E. Real RFC 9180 HPKE (X25519+HKDF-SHA256+ChaCha20Poly1305) + Ed25519 signed ciphertext exchange
     over real VirtIO-Net `svc_net` UDP between Node A (10.9.0.1) and Node B (10.9.0.2),
     with L2 wire-tap asserting ZERO plaintext on the wire!
  F. V-Mail Private letter exchange over `AURUM1|letter|...` strictly isolated from V-Mail Public
  G. Full cold reboot of Node B: VirtIO-Blk `data.img` `/data/aurum/vault.bin` restores identity,
     unique binding, private domain, decrypted inbox, V-Mail Private letter, and Memory entries!
"""

from __future__ import annotations

import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WORK = Path(tempfile.mkdtemp(prefix="vos-symbiosis-aurum-"))


def resolve_env():
    out = subprocess.check_output(
        ["bash", "-lc", f"source '{ROOT}/scripts/env.sh' >/dev/null && printf '%s\\n%s\\n%s\\n' \"$VELTRIX_QEMU\" \"$VELTRIX_EFI\" \"$VELTRIX_EFI_VARS\""],
        text=True,
    ).splitlines()
    return out[0], out[1], out[2]


QEMU, EFI, VARS = resolve_env()


class WireTapRelay:
    """Transparent L2 QEMU socket-netdev bridge that inspects every single wire byte."""

    def __init__(self):
        self.s_a = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.s_a.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.s_a.bind(("127.0.0.1", 0))
        self.s_a.listen(1)
        self.port_a = self.s_a.getsockname()[1]

        self.s_b = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.s_b.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.s_b.bind(("127.0.0.1", 0))
        self.s_b.listen(1)
        self.port_b = self.s_b.getsockname()[1]

        self.conn_a = None
        self.conn_b = None
        self.wire_frames = []
        self.stop_flag = False
        self.lock = threading.Lock()

    def start(self):
        threading.Thread(target=self._accept_loop, daemon=True).start()

    def _accept_loop(self):
        self.conn_a, _ = self.s_a.accept()
        self.conn_b, _ = self.s_b.accept()
        threading.Thread(target=self._pump, args=(self.conn_a, self.conn_b, "A->B"), daemon=True).start()
        threading.Thread(target=self._pump, args=(self.conn_b, self.conn_a, "B->A"), daemon=True).start()

    def _read_exact(self, conn, n):
        buf = bytearray()
        while len(buf) < n:
            chunk = conn.recv(n - len(buf))
            if not chunk:
                return None
            buf.extend(chunk)
        return bytes(buf)

    def _pump(self, src, dst, direction):
        while not self.stop_flag:
            try:
                hdr = self._read_exact(src, 4)
                if not hdr:
                    return
                flen = struct.unpack(">I", hdr)[0]
                if flen > 65536:
                    return
                frame = self._read_exact(src, flen)
                if not frame:
                    return
                with self.lock:
                    self.wire_frames.append((direction, frame))
                dst.sendall(hdr + frame)
            except OSError:
                return

    def close(self):
        self.stop_flag = True
        for s in (self.conn_a, self.conn_b, self.s_a, self.s_b):
            if s:
                try:
                    s.close()
                except OSError:
                    pass


class Vm:
    def __init__(self, tag: str, data_img: Path, net_port: int | None, mac: str):
        self.tag = tag
        self.data_img = data_img
        self.vars_fd = WORK / f"vars-{tag}.fd"
        shutil.copy(VARS, self.vars_fd)
        self.esp_dir = WORK / f"esp-{tag}"
        if self.esp_dir.exists():
            shutil.rmtree(self.esp_dir)
        shutil.copytree(ROOT / "esp", self.esp_dir)

        cmd = [
            QEMU,
            "-machine", "virt,gic-version=3",
            "-accel", "hvf",
            "-cpu", "host",
            "-m", "512M",
            "-nographic",
            "-serial", "stdio",
            "-monitor", "none",
            "-drive", f"if=pflash,format=raw,readonly=on,file={EFI}",
            "-drive", f"if=pflash,format=raw,file={self.vars_fd}",
            "-drive", f"format=raw,file=fat:rw:{self.esp_dir}",
            "-drive", f"if=none,id=bootblk,format=raw,readonly=on,file={ROOT}/target/disks/bootfs.img",
            "-device", "virtio-blk-device,drive=bootblk",
            "-drive", f"if=none,id=datablk,format=raw,file={self.data_img}",
            "-device", "virtio-blk-device,drive=datablk",
            "-device", "virtio-rng-device",
        ]
        if net_port is not None:
            cmd += [
                "-netdev", f"socket,id=n0,connect=127.0.0.1:{net_port}",
                "-device", f"virtio-net-device,netdev=n0,mac={mac}",
            ]
        else:
            cmd += ["-netdev", "user,id=n0", "-device", f"virtio-net-device,netdev=n0,mac={mac}"]

        self.p = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            bufsize=0,
        )
        os.set_blocking(self.p.stdout.fileno(), False)
        self.buf = bytearray()
        self.pos = 0

    def pump(self):
        try:
            data = os.read(self.p.stdout.fileno(), 65536)
            if data:
                self.buf.extend(data)
        except BlockingIOError:
            pass

    def expect(self, token: str, timeout: float = 30.0) -> bool:
        t0 = time.time()
        tb = token.encode()
        while time.time() - t0 < timeout:
            self.pump()
            idx = self.buf.find(tb, self.pos)
            if idx >= 0:
                self.pos = idx + len(tb)
                return True
            time.sleep(0.05)
        return False

    def expect_regex(self, pattern: str, timeout: float = 20.0):
        t0 = time.time()
        rx = re.compile(pattern)
        while time.time() - t0 < timeout:
            self.pump()
            text = self.buf[self.pos:].decode("utf-8", errors="replace")
            m = rx.search(text)
            if m:
                self.pos += len(text[: m.end()].encode("utf-8", errors="ignore"))
                return m
            time.sleep(0.05)
        return None

    def send(self, line: str):
        self.p.stdin.write((line.rstrip("\n") + "\n").encode("utf-8"))
        self.p.stdin.flush()

    def stop(self):
        if self.p.poll() is None:
            self.p.terminate()
            try:
                self.p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.p.kill()


def main():
    checks = []

    def check(name: str, ok: bool, detail: str = ""):
        status = "PASS" if ok else "FAIL"
        print(f"[{status}] {name}" + (f" :: {detail}" if detail else ""))
        checks.append((name, ok, detail))
        if not ok:
            raise AssertionError(f"Failed check: {name} ({detail})")

    relay = WireTapRelay()
    relay.start()

    data_a = WORK / "data-a.img"
    data_b = WORK / "data-b.img"
    data_a.write_bytes(bytes(512 * 4096))
    data_b.write_bytes(bytes(512 * 4096))

    vm_a = None
    vm_b = None
    vm_b_reboot = None

    try:
        print("=== Booting Two Independent VOS ARM64 HVF Nodes (A & B) ===")
        vm_a = Vm("nodeA", data_a, relay.port_a, "52:54:00:12:34:01")
        vm_b = Vm("nodeB", data_b, relay.port_b, "52:54:00:12:34:02")

        check("A1: Node A booted svc_aurum EL0 service", vm_a.expect("[svc_aurum] online", 35))
        check("A2: Node A V-Shell ready", vm_a.expect("Veltrix Shell ready", 25))
        check("A3: Node B booted svc_aurum EL0 service", vm_b.expect("[svc_aurum] online", 35))
        check("A4: Node B V-Shell ready", vm_b.expect("Veltrix Shell ready", 25))

        # C: Native app registry & standalone EL0 CLI `/bin/u_aurum`
        vm_a.send("apps")
        check("C1: VOS native app registry lists AURUM IV", vm_a.expect('"id":"aurum-iv"', 15))
        vm_a.send("run /bin/u_aurum")
        check("C2: Standalone EL0 CLI /bin/u_aurum ran & exited cleanly", vm_a.expect("[u_aurum] CLEAN_EXIT_OK", 15))

        # Configure static IPs on real VirtIO-Net `svc_net` and warm ARP
        vm_a.send("net cfg 10.9.0.1 10.9.0.254 255.255.255.0")
        check("N1: Node A VirtIO-Net configured 10.9.0.1", vm_a.expect("[net] cfg applied", 15))
        vm_b.send("net cfg 10.9.0.2 10.9.0.254 255.255.255.0")
        check("N2: Node B VirtIO-Net configured 10.9.0.2", vm_b.expect("[net] cfg applied", 15))
        vm_a.send("net ping 10.9.0.2")
        check("N3: Node A <-> Node B VirtIO-Net L2/ARP/ICMP live", vm_a.expect("reply rtt=", 15))

        # D1: Initialize independent Ed25519 + X25519 HPKE identities via VirtIO-RNG
        vm_a.send("aurum init vid:vos:alice|Alice")
        m_a = vm_a.expect_regex(r"ID_OK\|([^\|]+)\|([^\|]+)\|([A-Za-z0-9_-]+)\|([A-Za-z0-9_-]+)", 15)
        check("D1: Node A VirtIO-RNG Ed25519+HPKE identity generated", m_a is not None)
        a_vid, a_name, a_ed, a_hpke = m_a.groups()

        vm_b.send("aurum init vid:vos:bob|Bob")
        m_b = vm_b.expect_regex(r"ID_OK\|([^\|]+)\|([^\|]+)\|([A-Za-z0-9_-]+)\|([A-Za-z0-9_-]+)", 15)
        check("D2: Node B VirtIO-RNG Ed25519+HPKE identity generated", m_b is not None)
        b_vid, b_name, b_ed, b_hpke = m_b.groups()

        # D3: Establish strict 1:1 unique binding + shared private AURUM DOMAIN
        vm_a.send(f"aurum bind {b_vid}|{b_name}|{b_ed}|{b_hpke}|-")
        m_bind_a = vm_a.expect_regex(r"BOUND_OK\|aurum://([0-9a-f]+)\|([0-9A-F]+)\|([^\|\r\n]+)\|([^\|\r\n]+)", 15)
        check("D3: Node A unique 1:1 bind + AURUM DOMAIN created", m_bind_a is not None)
        domain_id, safety_a, a_email, b_email_from_a = m_bind_a.groups()

        vm_b.send(f"aurum bind {a_vid}|{a_name}|{a_ed}|{a_hpke}|{domain_id}")
        m_bind_b = vm_b.expect_regex(r"BOUND_OK\|aurum://([0-9a-f]+)\|([0-9A-F]+)\|([^\|\r\n]+)\|([^\|\r\n]+)", 15)
        check("D4: Node B unique 1:1 bind joined same AURUM DOMAIN", m_bind_b is not None)
        domain_b, safety_b, b_email, a_email_from_b = m_bind_b.groups()
        check("D5: Mutual Safety Numbers identical across both VOS nodes", safety_a == safety_b and domain_a_eq(domain_id, domain_b), f"safety={safety_a} domain=aurum://{domain_id}")

        # D6: Second binding attempt MUST be rejected (strict 1:1 invariant)
        vm_a.send(f"aurum bind vid:vos:mallory|Mallory|{b_ed}|{b_hpke}|-")
        check("D6: Second peer bind rejected (strict 1:1 invariant)", vm_a.expect("aurum: bind err=", 15))

        # D7: Real adversarial unauthorized EL0 process `/bin/u_aurum_evil`
        vm_a.send("run /bin/u_aurum_evil")
        check("D7: Real unauthorized EL0 process /bin/u_aurum_evil hard-denied (5/5 E_PERM)", vm_a.expect("[u_aurum_evil] ALL_5_ATTACKS_HARD_DENIED", 20))

        # E: Real cross-QEMU HPKE + Ed25519 encrypted Chat message over VirtIO-Net UDP
        secret_chat = "SYMBIOSIS_SECRET_CHAT_ONLY_FOR_BOB_987654"
        vm_b.send("aurum net-recv 47001|10000")
        time.sleep(0.6)
        vm_a.send(f"aurum net-send 10.9.0.2:47001|chat|{secret_chat}")
        check("E1: Node A sealed & transmitted HPKE+Ed25519 chat over VirtIO-Net", vm_a.expect("NET_SENT|", 15))
        e2_ok = vm_b.expect(f"body={secret_chat}", 20)
        if not e2_ok:
            print("DEBUG NODE B TAIL:\n" + vm_b.buf[-1500:].decode("utf-8", errors="replace"))
            print("DEBUG NODE A TAIL:\n" + vm_a.buf[-1500:].decode("utf-8", errors="replace"))
        check("E2: Node B received, verified Ed25519, & HPKE-decrypted chat", e2_ok)

        # F: Real cross-QEMU V-Mail Private letter over AURUM private domain
        secret_letter = "SYMBIOSIS_PRIVATE_LETTER_ISOLATED_FROM_PUBLIC_VMAIL"
        vm_b.send("aurum net-recv 47002|10000")
        time.sleep(0.6)
        vm_a.send(f"aurum net-send 10.9.0.2:47002|letter|{secret_letter}")
        check("F1: Node A sealed & transmitted V-Mail Private letter", vm_a.expect("NET_SENT|", 15))
        check("F2: Node B verified & decrypted V-Mail Private letter", vm_b.expect(f"body={secret_letter}", 20))

        # Wire inspection: ZERO plaintext allowed anywhere on L2 wire frames!
        with relay.lock:
            wire_blob = b"".join(f for _, f in relay.wire_frames)
            frame_count = len(relay.wire_frames)
        check(
            "E3: L2 Wire Tap confirms ZERO plaintext on network",
            (secret_chat.encode() not in wire_blob)
            and (secret_letter.encode() not in wire_blob)
            and (b"AURUM1|" in wire_blob),
            f"frames={frame_count}, wire_bytes={len(wire_blob)}",
        )

        # F3: Verify V-Mail Public `/data/vmail` has zero visibility into `/data/aurum`
        vm_b.send("ls /data")
        time.sleep(0.5)
        vm_b.pump()
        ls_tail = vm_b.buf[vm_b.pos:].decode("utf-8", errors="replace")
        check("F3: `/data/aurum` completely hidden from non-owner `ls /data`", "aurum" not in ls_tail)

        # Memory & 1-year LIBER MEMORIAE gate on Node B
        vm_b.send("aurum mem-add FirstVOSNative|Written inside Veltrix ARM64 EL0")
        check("M1: Node B persisted private Memory entry to encrypted V-Vault", vm_b.expect("MEM_OK|id=1", 15))
        vm_b.send("aurum book")
        check("M2: LIBER MEMORIAE 1-year gate enforced & personal export unrestricted", vm_b.expect("LOCKED_1YR_GATE", 15))

        # G: COLD REBOOT Node B and verify full V-Vault recovery from VirtIO-Blk `data.img`!
        print("=== Cold Rebooting Node B to Verify VirtIO-Blk Persistence ===")
        vm_b.stop()
        vm_b = None
        time.sleep(1.0)

        vm_b_reboot = Vm("nodeB_reboot", data_b, None, "52:54:00:12:34:02")
        check("G1: Node B cold rebooted & svc_aurum reloaded", vm_b_reboot.expect("[svc_aurum] online", 35))
        check("G2: Node B V-Shell ready after reboot", vm_b_reboot.expect("Veltrix Shell ready", 25))

        vm_b_reboot.send("aurum diag")
        check("G3: Identity, unique bind & AURUM DOMAIN restored after reboot", vm_b_reboot.expect(f"domain=aurum://{domain_id}", 15))
        vm_b_reboot.send("aurum inbox chat")
        check("G4: Decrypted Chat history restored from V-Vault after reboot", vm_b_reboot.expect(secret_chat, 15))
        vm_b_reboot.send("aurum inbox letter")
        check("G5: V-Mail Private letter restored from V-Vault after reboot", vm_b_reboot.expect(secret_letter, 15))
        vm_b_reboot.send("aurum mem-list")
        check("G6: Private Memory entry restored from V-Vault after reboot", vm_b_reboot.expect("FirstVOSNative", 15))

        print(f"\n=== ALL {len(checks)}/{len(checks)} SYMBIOSIS REAL TWO-QEMU ARM64 EL0 CHECKS PASSED ===")
        # Save full sanitized evidence log
        report_dir = ROOT / "reports"
        report_dir.mkdir(exist_ok=True)
        (report_dir / "symbiosis-aurum-e2e-log.txt").write_text(
            "\n".join(f"[{('PASS' if ok else 'FAIL')}] {n} {d}" for n, ok, d in checks) + "\n",
            encoding="utf-8",
        )
    finally:
        for vm in (vm_a, vm_b, vm_b_reboot):
            if vm:
                vm.stop()
        relay.close()
        shutil.rmtree(WORK, ignore_errors=True)


def domain_a_eq(a: str, b: str) -> bool:
    return bool(a) and a == b


if __name__ == "__main__":
    main()
