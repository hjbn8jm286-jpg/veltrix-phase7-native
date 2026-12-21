#!/usr/bin/env python3
"""
Phase 6.1 Full End-to-End Real Integration Acceptance:
  V-Mail (v_shell) -> svc_federation (EL0) -> VOS Native SDK (HPKE + Ed25519)
  -> svc_net -> TCP/TLS 1.3 (tls13_gateway) -> Live Federation Node A
  -> Sovereign + Treaty -> CA-HTTPS -> Live Federation Node B
  -> Live NATS JetStream Pulse -> Independent Recipient (vault-sidecar) -> ACK & Reply!

Zero Mock Gateway. Zero static MLS keys. Fails closed on any mock or secret leak.
"""
from __future__ import annotations

import base64
import json
import os
import re
import secrets
import shutil
import socket
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

VOS_ROOT = Path(__file__).resolve().parent.parent
FED_ROOT = Path(os.environ.get("VF_FED_ROOT", next(
    (d for d in (VOS_ROOT.parent / "veltrix-federation", VOS_ROOT.parent / "veltrix-foedus",
                 Path.home() / "Veltrix-Phase61/veltrix-federation-phase61") if d.is_dir()),
    VOS_ROOT.parent / "veltrix-foedus",
)))
NATS_BIN = Path(os.environ.get("VF_NATS_BIN") or shutil.which("nats-server") or
                Path.home() / ".local/bin/nats-server")
SIDECAR_BIN = FED_ROOT / "vault-sidecar/target/release/vault-sidecar"
TLS_GW_BIN = Path(os.environ.get(
    "VELTRIX_TLS_GATEWAY", VOS_ROOT / "target/aarch64-apple-darwin/release/examples/tls13_gateway",
))
QEMU_ROOT = Path.home() / "Veltrix-Native-tools/cellar/qemu/11.1.3"
QEMU_BIN = os.environ.get("VELTRIX_QEMU") or shutil.which("qemu-system-aarch64") or str(
    QEMU_ROOT / "bin/qemu-system-aarch64"
)


def firmware(variable: str, filename: str) -> str:
    local = VOS_ROOT / "third_party" / filename
    return os.environ.get(variable) or str(local if local.is_file() else QEMU_ROOT / "share/qemu" / filename)


EFI_CODE = firmware("VELTRIX_EFI", "edk2-aarch64-code.fd")
EFI_VARS = firmware("VELTRIX_EFI_VARS", "edk2-arm-vars.fd")

for pkg in ("core", "genesis", "identity", "vault", "pulse", "sovereign", "treaty"):
    p = str(FED_ROOT / pkg)
    if p not in sys.path:
        sys.path.insert(0, p)

from veltrix_federation_core.server import create_server  # noqa: E402
from veltrix_vault.sidecar_client import EndpointSidecar  # noqa: E402


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def wait_port(host: str, port: int, timeout: float = 10.0) -> None:
    t0 = time.time()
    while time.time() - t0 < timeout:
        try:
            with socket.create_connection((host, port), timeout=0.4):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"port {host}:{port} did not open within {timeout}s")


def gen_https_certs(d: Path) -> tuple[Path, Path, Path]:
    ca_key = d / "ca.key"
    ca_crt = d / "ca.crt"
    ca_ext = d / "ca.ext"
    srv_key = d / "srv.key"
    srv_csr = d / "srv.csr"
    srv_crt = d / "srv.crt"
    ext = d / "srv.ext"
    ca_ext.write_text(
        "[v3_ca]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n",
        encoding="utf-8",
    )
    ext.write_text(
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth\n"
        "subjectKeyIdentifier=hash\n"
        "authorityKeyIdentifier=keyid,issuer\n"
        "subjectAltName=DNS:localhost,IP:127.0.0.1\n",
        encoding="utf-8",
    )
    subprocess.run(["openssl", "genrsa", "-out", str(ca_key), "2048"], check=True, capture_output=True)
    subprocess.run(
        ["openssl", "req", "-x509", "-new", "-nodes", "-key", str(ca_key), "-sha256", "-days", "7",
         "-subj", "/CN=Veltrix-P61-CA", "-config", str(ca_ext), "-extensions", "v3_ca", "-out", str(ca_crt)],
        check=True, capture_output=True,
    )
    subprocess.run(["openssl", "genrsa", "-out", str(srv_key), "2048"], check=True, capture_output=True)
    subprocess.run(
        ["openssl", "req", "-new", "-key", str(srv_key), "-subj", "/CN=127.0.0.1", "-out", str(srv_csr)],
        check=True, capture_output=True,
    )
    subprocess.run(
        ["openssl", "x509", "-req", "-in", str(srv_csr), "-CA", str(ca_crt), "-CAkey", str(ca_key),
         "-CAcreateserial", "-out", str(srv_crt), "-days", "7", "-sha256", "-extfile", str(ext)],
        check=True, capture_output=True,
    )
    return ca_crt, srv_crt, srv_key


class VmSession:
    def __init__(self, name: str, work: Path, bootfs: Path, data_img: Path, esp_src: Path):
        self.name = name
        self.work = work
        self.work.mkdir(parents=True, exist_ok=True)
        esp_copy = work / "esp"
        if esp_copy.exists():
            shutil.rmtree(esp_copy)
        shutil.copytree(esp_src, esp_copy)
        vars_copy = work / "vars.fd"
        shutil.copy2(EFI_VARS, vars_copy)

        cmd = [
            QEMU_BIN,
            "-machine", "virt,gic-version=3",
            "-accel", "hvf",
            "-cpu", "host",
            "-m", "512M",
            "-nographic",
            "-serial", "stdio",
            "-monitor", "none",
            "-global", "virtio-mmio.force-legacy=false",
            "-drive", f"if=pflash,format=raw,readonly=on,file={EFI_CODE}",
            "-drive", f"if=pflash,format=raw,file={vars_copy}",
            "-drive", f"format=raw,file=fat:rw:{esp_copy}",
            "-drive", f"if=none,id=bootdisk,format=raw,readonly=on,file={bootfs}",
            "-device", "virtio-blk-device,drive=bootdisk",
            "-drive", f"if=none,id=datablk,format=raw,file={data_img}",
            "-device", "virtio-blk-device,drive=datablk",
            "-device", "virtio-rng-device",
            "-netdev", "user,id=net0",
            "-device", "virtio-net-device,netdev=net0,mac=52:54:00:61:61:01",
        ]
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

    def pump(self) -> None:
        if not self.p.stdout:
            return
        while True:
            try:
                chunk = self.p.stdout.read(8192)
            except BlockingIOError:
                break
            if not chunk:
                break
            self.buf.extend(chunk)

    def expect(self, token: str, timeout: float = 30.0) -> str:
        t0 = time.time()
        tb = token.encode("utf-8")
        while time.time() - t0 < timeout:
            self.pump()
            idx = self.buf.find(tb, self.pos)
            if idx != -1:
                seg = bytes(self.buf[self.pos:idx + len(tb)]).decode("utf-8", "replace")
                self.pos = idx + len(tb)
                return seg
            if self.p.poll() is not None:
                self.pump()
                break
            time.sleep(0.03)
        tail = bytes(self.buf[max(0, self.pos - 500):]).decode("utf-8", "replace")
        raise TimeoutError(f"[{self.name}] timeout waiting for {token!r}; tail:\n{tail}")

    def send(self, text: str, delay: float = 0.008) -> None:
        assert self.p.stdin
        for ch in text.encode("utf-8"):
            self.p.stdin.write(bytes([ch]))
            self.p.stdin.flush()
            if delay > 0:
                time.sleep(delay)

    def cmd(self, line: str, timeout: float = 30.0) -> str:
        self.send(line + "\n", delay=0.004)
        return self.expect("veltrix> ", timeout=timeout)

    def text(self) -> str:
        self.pump()
        return self.buf.decode("utf-8", "replace")

    def close(self) -> None:
        if self.p.poll() is None:
            try:
                self.p.terminate()
                self.p.wait(timeout=3)
            except Exception:
                self.p.kill()
                self.p.wait()
        for stream in (self.p.stdin, self.p.stdout):
            if stream is not None:
                stream.close()


def http_req(ssl_ctx: ssl.SSLContext, base: str, method: str, path: str, body: dict | None = None, token: str | None = None) -> tuple[int, dict]:
    headers = {}
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(base + path, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=10, context=ssl_ctx) as r:
            return r.status, json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, {"ok": False, "raw": raw}


def main() -> int:
    for req_path in (NATS_BIN, SIDECAR_BIN, TLS_GW_BIN):
        if not req_path.exists():
            print(f"MISSING binary: {req_path}", file=sys.stderr)
            return 2

    bootfs = VOS_ROOT / "target/disks/bootfs.img"
    esp_src = VOS_ROOT / "esp"
    for asset in (bootfs, esp_src / "EFI/BOOT/BOOTAA64.EFI", Path(EFI_CODE), Path(EFI_VARS)):
        if not asset.is_file():
            print(f"Missing image or firmware: {asset}. Build the interactive guest first.", file=sys.stderr)
            return 2
    work = Path(tempfile.mkdtemp(prefix="qemu-p61-", dir=VOS_ROOT / "target"))

    results: list[tuple[str, bool, str]] = []

    def check(name: str, ok: bool, detail: str = "") -> None:
        results.append((name, bool(ok), detail))
        mark = "PASS" if ok else "FAIL"
        print(f"{mark} {name}" + (f" ({detail})" if detail else ""), flush=True)
        if not ok:
            raise AssertionError(f"Failed check: {name}: {detail}")

    tmp = Path(tempfile.mkdtemp(prefix="vf-p61-vos-e2e-"))
    nats_proc = None
    gw_proc = None
    sc_proc = None
    srv_a = None
    srv_b = None
    bob_sc = None
    vm1 = None
    vm2 = None

    try:
        nats_port = free_port()
        port_a_https = free_port()
        port_a_edge = free_port()
        port_b_https = free_port()
        gw_port = 18443

        # 1. Start real NATS JetStream
        nats_dir = tmp / "nats"
        nats_dir.mkdir()
        nats_proc = subprocess.Popen(
            [str(NATS_BIN), "-a", "127.0.0.1", "-js", "-p", str(nats_port), "-sd", str(nats_dir)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        wait_port("127.0.0.1", nats_port)

        # 2. Start real Federation Node A & Node B over CA-verified HTTPS + loopback edge HTTP for tls13_gateway
        ca_crt, srv_crt, srv_key = gen_https_certs(tmp)
        ssl_ctx = ssl.create_default_context(cafile=str(ca_crt))
        op_tok = "tok-op-p61-e2e"

        def mk_cfg(name: str, port: int, edge_port: int | None = None) -> dict:
            d = tmp / name
            d.mkdir(parents=True, exist_ok=True)
            sc = {
                "host": "127.0.0.1",
                "port": port,
                "bind_public": False,
                "tls_cert": str(srv_crt),
                "tls_key": str(srv_key),
                "tls_ca": str(ca_crt),
            }
            if edge_port is not None:
                sc["edge_http_port"] = edge_port
            return {
                "project": {"name": name, "motto": "phase61"},
                "server": sc,
                "security": {
                    "require_auth": True,
                    "tokens": {
                        op_tok: {"principal_id": "prin-op-p61", "roles": ["operator", "domain_admin"]}
                    },
                },
                "genesis": {"data_dir": str(d)},
                "pulse": {"broker_url": f"nats://127.0.0.1:{nats_port}", "connect_broker": True},
            }

        srv_a = create_server(mk_cfg("node_a", port_a_https, edge_port=port_a_edge))
        srv_b = create_server(mk_cfg("node_b", port_b_https))
        threading.Thread(target=srv_a.serve_forever, daemon=True).start()
        threading.Thread(target=srv_b.serve_forever, daemon=True).start()
        url_a = f"https://127.0.0.1:{port_a_https}"
        url_b = f"https://127.0.0.1:{port_b_https}"
        wait_port("127.0.0.1", port_a_https)
        wait_port("127.0.0.1", port_a_edge)
        wait_port("127.0.0.1", port_b_https)

        # 3. Start real TLS 1.3 Ed25519 Gateway (rustls / veltrix-tls) facing VOS QEMU
        def start_tls_gw() -> subprocess.Popen:
            p = subprocess.Popen(
                [str(TLS_GW_BIN), "--listen", f"127.0.0.1:{gw_port}", "--upstream", f"127.0.0.1:{port_a_edge}"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.STDOUT,
            )
            wait_port("127.0.0.1", gw_port)
            return p

        gw_proc = start_tls_gw()

        # 4. Provision Node B recipient Bob via real vault-sidecar (endpoint-owned keys)
        sc_sock = tmp / "bob_sidecar.sock"
        sc_tok = secrets.token_hex(24)
        sc_state = tmp / "bob_sidecar_state"
        sc_state.mkdir(parents=True, exist_ok=True)
        sc_proc = subprocess.Popen(
            [str(SIDECAR_BIN), "--listen", str(sc_sock), "--token", sc_tok, "--state-dir", str(sc_state)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        t_sc = time.time()
        while time.time() - t_sc < 8.0 and not sc_sock.exists():
            time.sleep(0.05)
        bob_sc = EndpointSidecar(sc_sock, sc_tok)

        st, reg_b = http_req(ssl_ctx, url_b, "POST", "/v1/identity/register", {"identity_type": "HUMAN", "display_name": "Peer Bob"})
        check("Node B registers Bob", st == 200, f"id={reg_b['identity']['identity_id']}")
        bob_id = reg_b["identity"]["identity_id"]
        bob_kid = reg_b["identity"]["keys"][0]["key_id"]
        st, chl_b = http_req(ssl_ctx, url_b, "POST", "/v1/identity/challenge", {"identity_id": bob_id, "key_id": bob_kid, "service": "veltrix-federation", "purpose": "auth"})
        sig_b = srv_b.RequestHandlerClass.identity_api.engine.sign_registered_challenge(bob_id, bob_kid, chl_b["challenge"]["challenge_id"])["signature"]
        st, ver_b = http_req(ssl_ctx, url_b, "POST", "/v1/identity/verify", {"identity_id": bob_id, "key_id": bob_kid, "challenge_id": chl_b["challenge"]["challenge_id"], "signature": sig_b})
        bob_tok = ver_b["session_token"]
        bob_hpke = bob_sc.call("hpke.generate", {"identity_id": bob_id})
        st, _ = http_req(
            ssl_ctx, url_b, "POST", "/v1/vault/keys/register",
            {
                "owner_identity_id": bob_id,
                "domain_id": "dom-peer-b",
                "key_type": "identity_encryption",
                "algorithm": "X25519",
                "key_purpose": "e2e",
                "public_key": bob_hpke["public_key"],
                "secure_storage_reference": "sidecar://bob",
                "trust_binding": {"confirmed": True, "source": "sidecar"},
            },
            token=bob_tok,
        )
        check("Node B Vault stores Bob X25519 pubkey", st == 200)

        # 5. Bootstrap Treaty & Sovereign domains A <-> B over CA-HTTPS
        st, boot_a = http_req(ssl_ctx, url_a, "POST", "/v1/treaty/bootstrap", {"domain_id": "dom-vos-a", "domain_name": "VOS Domain A", "identity_id": "prin-op-p61", "gateway_endpoint": url_a}, token=op_tok)
        check("Node A treaty bootstrap", st == 200)
        st, boot_b = http_req(ssl_ctx, url_b, "POST", "/v1/treaty/bootstrap", {"domain_id": "dom-peer-b", "domain_name": "Peer Domain B", "identity_id": "prin-op-p61", "gateway_endpoint": url_b}, token=op_tok)
        check("Node B treaty bootstrap", st == 200)

        srv_a.RequestHandlerClass.sovereign_api.engine.bootstrap_domain("dom-vos-a", "prin-op-p61", mode="owner")
        srv_b.RequestHandlerClass.sovereign_api.engine.bootstrap_domain("dom-peer-b", "prin-op-p61", mode="owner")
        st, _ = http_req(ssl_ctx, url_b, "POST", "/v1/sovereign/capabilities/grant", {"holder_identity_id": bob_id, "domain_scope": "dom-peer-b", "action_scope": "pulse.publish"}, token=op_tok)
        check("Sovereign grants Bob pulse.publish on Node B", st == 200)

        http_req(ssl_ctx, url_a, "POST", "/v1/treaty/peers/import", {"descriptor": boot_b["descriptor"], "auto_trust": True}, token=op_tok)
        http_req(ssl_ctx, url_b, "POST", "/v1/treaty/peers/import", {"descriptor": boot_a["descriptor"], "auto_trust": True}, token=op_tok)
        st, hs = http_req(ssl_ctx, url_a, "POST", "/v1/treaty/peers/verify", {"domain_id": "dom-peer-b"}, token=op_tok)
        check("Bilateral Treaty peer verify over HTTPS", st == 200 and hs.get("ok"))

        st, prop = http_req(
            ssl_ctx, url_a, "POST", "/v1/treaty/proposals",
            {
                "to_domain_id": "dom-peer-b",
                "treaty_type": "communication",
                "body": {
                    "allowed_message_types": ["vmail.hpke"],
                    "permissions": {"dom-vos-a": ["federation.message.send"], "dom-peer-b": ["federation.message.send"]},
                    "quotas": {"max_message_rate": 5000, "max_payload_bytes": 65536},
                },
                "push": True,
            },
            token=op_tok,
        )
        pid = prop["proposal_id"]
        http_req(ssl_ctx, url_b, "POST", f"/v1/treaty/proposals/{pid}/accept", {}, token=op_tok)
        http_req(ssl_ctx, url_a, "POST", f"/v1/treaty/proposals/{pid}/sign", {}, token=op_tok)
        http_req(ssl_ctx, url_b, "POST", f"/v1/treaty/proposals/{pid}/sign", {}, token=op_tok)
        st, ags = http_req(ssl_ctx, url_a, "GET", "/v1/treaty/agreements", token=op_tok)
        treaty_id = ags["agreements"][0]["treaty_id"]
        check("Bilateral Treaty active", st == 200 and ags["agreements"][0]["status"] == "active", treaty_id)

        # 6. Boot VOS QEMU VM 1 on fresh 2 MiB data.img
        data_img = work / "data.img"
        data_img.write_bytes(b"\x00" * (4096 * 512))
        vm1 = VmSession("VM1", work / "vm1", bootfs, data_img, esp_src)
        vm1.expect("veltrix> ", timeout=120.0)
        check("VM1 reaches v_shell + svc_federation online", "[svc:fed] online" in vm1.text())

        out = vm1.cmd("net cfg 10.0.2.15 10.0.2.2 255.255.255.0")
        check("VM1 net cfg applied", "[net] cfg applied" in out)

        st_out = vm1.cmd("vmail status")
        check("vmail status shows honest security levels", "LOCAL:READY, TLS:READY, HPKE E2EE:READY, MLS E2EE:UNAVAILABLE(E_NOSYS)" in st_out)

        mls_out = vm1.cmd("vmail send-mls")
        check("vmail send-mls returns honest E_NOSYS", "UNAVAILABLE" in mls_out and "E_NOSYS" in mls_out)

        # Local V-Mail roundtrip verifying explicit Security: LOCAL label
        vm1.send("vmail register local_a\n")
        vm1.expect("new password: ")
        vm1.send("LocalPass-1122\n")
        vm1.expect("confirm: ")
        vm1.send("LocalPass-1122\n")
        vm1.expect("veltrix> ")
        vm1.send("vmail login local_a\n")
        vm1.expect("password: ")
        vm1.send("LocalPass-1122\n")
        vm1.expect("veltrix> ")
        vm1.send("vmail send local_a LocalLabelTest\n")
        vm1.expect("body (end with")
        vm1.send("Local message check\n.\n")
        vm1.expect("shared passphrase")
        vm1.send("local-key-9988\n")
        vm1.expect("confirm: ")
        vm1.send("local-key-9988\n")
        vm1.expect("veltrix> ")
        list_out = vm1.cmd("vmail list")
        check("vmail list displays LOCAL security level", "LOCAL" in list_out and "local_a" in list_out)
        vm1.send("vmail read last\n")
        vm1.expect("shared passphrase: ")
        vm1.send("local-key-9988\n")
        read_out = vm1.expect("veltrix> ")
        check("vmail read displays Security: LOCAL", "Security: LOCAL" in read_out and "Local message check" in read_out)

        # 7. Configure svc_federation -> TLS 1.3 gateway -> live Node A
        cfg_out = vm1.cmd(f"vmail fed config 10.0.2.2 {gw_port} vos-peer.local dom-vos-a {treaty_id}")
        check("vmail fed config verifies live TLS 1.3 gateway", "OK|TLS1.3|" in cfg_out, cfg_out.strip())

        mls_fed_out = vm1.cmd("vmail fed send-mls bob ProbeMls")
        check("vmail fed send-mls returns honest E_NOSYS", "UNAVAILABLE (err=-1)" in mls_fed_out)

        # 8. Endpoint-owned Identity bind from VOS EL0
        bind_out = vm1.cmd("vmail fed bind VOS-Alice-EL0")
        m_bind = re.search(r"BOUND\|id=([^|\s]+)\|key=([^|\s]+)\|hpke_pk=([A-Za-z0-9+/=]+)", bind_out)
        check("vmail fed bind succeeds with endpoint-owned keys", m_bind is not None, bind_out.strip())
        alice_id, alice_key_id, alice_hpke_pk = m_bind.group(1), m_bind.group(2), m_bind.group(3)
        ready = vm1.cmd("vmail fed status")
        check("V-Mail federated endpoint online and authenticated",
              "online=1 bound=1 auth_ok=1" in ready, ready.strip())

        # Verify Node A really stores NO private key for VOS Alice (endpoint-owned Ed25519 + VOS HPKE)
        node_a_key_files = [p.name for p in (tmp / "node_a").rglob("*") if alice_id in p.name or alice_key_id in p.name]
        v_keys = srv_a.RequestHandlerClass.vault_api.engine.list_keys(owner_identity_id=alice_id)
        audit_rows = [
            r for r in srv_a.RequestHandlerClass.identity_api.engine.audit_for_identity(alice_id)
            if r.get("action") == "identity.create"
        ]
        ev_detail = audit_rows[0]["detail"] if audit_rows else {}
        check(
            "Node A stores zero private keys for VOS identity (endpoint-owned)",
            len(node_a_key_files) == 0
            and ev_detail.get("endpoint_owned_key") is True
            and any(k.get("secure_storage_reference") == "vos://el0/svc_federation" for k in v_keys),
            f"files={node_a_key_files}, audit={ev_detail}, vault={v_keys}",
        )

        # Pin Bob's HPKE public key
        c_out = vm1.cmd(f"vmail fed contact bob {bob_id} dom-peer-b {bob_hpke['public_key']}")
        check("vmail fed contact pins Bob HPKE pk", "CONTACT_OK|bob|" in c_out)

        # Verify Vault public key sync over TLS 1.3
        sync_out = vm1.cmd(f"vmail fed sync-contact self_alice {alice_id} dom-vos-a")
        check("vmail fed sync-contact fetches Vault X25519 pk over TLS 1.3", "CONTACT_OK|self_alice|" in sync_out or "CONTACT_PINNED|" in sync_out)

        # Verify malicious pubkey substitution rejection
        bad_pk = base64.b64encode(b"\x42" * 32).decode()
        sub_out = vm1.cmd(f"vmail fed contact bob {bob_id} dom-peer-b {bad_pk}")
        check("Malicious pubkey substitution rejected (E_PERM)", "err=-4" in sub_out or "permission" in sub_out.lower())

        # 9. Sovereign deny-by-default BEFORE grant -> 403 -> E_PERM
        deny_out = vm1.cmd("vmail fed send bob SovereignGate|Should be denied before grant")
        check("Sovereign denies VOS send BEFORE pulse.publish grant (E_PERM)", "err=-4" in deny_out or "permission" in deny_out.lower())

        # Grant Sovereign capability to VOS Alice on Node A
        st, _ = http_req(
            ssl_ctx, url_a, "POST", "/v1/sovereign/capabilities/grant",
            {"holder_identity_id": alice_id, "domain_scope": "dom-vos-a", "action_scope": "pulse.publish"},
            token=op_tok,
        )
        check("Sovereign grants Alice pulse.publish on Node A", st == 200)

        # 10. Real E2EE VOS -> Node A -> Treaty -> HTTPS -> Node B -> NATS Pulse -> Bob!
        SECRET_VOS_MSG = "VOS_REAL_E2EE_PAYLOAD_7719_NO_MOCK"
        send_out = vm1.cmd(f"vmail fed send bob Phase61Live|{SECRET_VOS_MSG}")
        check("VOS sends real HPKE E2EE message across Treaty", "[HPKE E2EE] SENT|HPKE E2EE|" in send_out, send_out.strip())

        st, inbox_b = http_req(ssl_ctx, url_b, "GET", "/v1/pulse/inbox?limit=10", token=bob_tok)
        check("Node B Pulse inbox holds VOS message", st == 200 and len(inbox_b["messages"]) >= 1)
        m0 = inbox_b["messages"][-1]
        aad_ab = f"vf-vault/0.1|{treaty_id}|{alice_id}|{bob_id}".encode("utf-8")
        opened_b = bob_sc.call(
            "hpke.open",
            {
                "identity_id": bob_id,
                "encapsulated_key": m0["encryption_metadata"]["encapsulated_key"],
                "aad": base64.b64encode(aad_ab).decode(),
                "ciphertext": m0["ciphertext"],
            },
        )
        check("Bob vault-sidecar decrypts VOS HPKE ciphertext", bool(opened_b.get("plaintext")))
        pt_b = base64.b64decode(opened_b["plaintext"]).decode("utf-8")
        check("Decrypted plaintext matches VOS message exactly", SECRET_VOS_MSG in pt_b and "Phase61Live" in pt_b)
        st, _ = http_req(ssl_ctx, url_b, "POST", f"/v1/pulse/messages/{m0['message_id']}/ack", {"level": "acknowledged"}, token=bob_tok)
        check("Bob ACKs message on Node B Pulse", st == 200)

        # Verify ZERO plaintext in ALL Node A & Node B SQLite databases
        leaks = []
        for db in (tmp / "node_a").glob("*.sqlite3"):
            raw = db.read_bytes()
            if SECRET_VOS_MSG.encode() in raw:
                leaks.append(str(db))
        for db in (tmp / "node_b").glob("*.sqlite3"):
            raw = db.read_bytes()
            if SECRET_VOS_MSG.encode() in raw:
                leaks.append(str(db))
        check("Zero plaintext stored in Node A / Node B SQLite DBs", len(leaks) == 0, f"leaks={leaks}")

        # 11. Real Reply Bob (vault-sidecar) -> Node B -> Treaty -> HTTPS -> Node A -> Pulse -> VOS poll & search!
        SECRET_BOB_REPLY = "BOB_REAL_HPKE_REPLY_4492"
        st, a_pks = http_req(ssl_ctx, url_a, "GET", f"/v1/vault/identities/{alice_id}/public-keys", token=op_tok)
        check("Bob resolves VOS Alice Vault X25519 pubkey", st == 200 and len(a_pks["keys"]) >= 1)
        alice_vault_pk = a_pks["keys"][0]["public_key"]
        check("Vault X25519 pubkey matches VOS bound key", alice_vault_pk == alice_hpke_pk)

        aad_ba = f"vf-vault/0.1|{treaty_id}|{bob_id}|{alice_id}".encode("utf-8")
        pt_ba = f"Subject: ReplyFromBob\n\n{SECRET_BOB_REPLY}".encode("utf-8")
        sealed_ba = bob_sc.call(
            "hpke.seal",
            {
                "recipient_public_key": alice_vault_pk,
                "aad": base64.b64encode(aad_ba).decode(),
                "plaintext": base64.b64encode(pt_ba).decode(),
            },
        )
        check("Bob vault-sidecar seals HPKE reply for VOS Alice", bool(sealed_ba.get("ciphertext")))
        st, sent_ba = http_req(
            ssl_ctx, url_b, "POST", "/v1/treaty/messages",
            {
                "treaty_id": treaty_id,
                "recipient_identity_id": alice_id,
                "encrypted_payload": sealed_ba["ciphertext"],
                "message_type": "vmail.hpke",
                "encryption_metadata": {
                    "suite": "HPKE_X25519_HKDF_SHA256_CHACHA20POLY1305",
                    "encapsulated_key": sealed_ba["encapsulated_key"],
                    "aad_b64": base64.b64encode(aad_ba).decode(),
                    "security_level": "HPKE E2EE",
                },
            },
            token=bob_tok,
        )
        check("Node B sends HPKE reply over HTTPS Treaty to Node A", st == 200 and sent_ba["delivery"]["ok"])

        poll_out = vm1.cmd("vmail fed poll")
        check("VOS polls Pulse, opens HPKE reply, ACKs over TLS 1.3", "POLL|new=1|total=1|open_fail=0" in poll_out, poll_out.strip())
        poll_dup = vm1.cmd("vmail fed poll")
        check("Second poll deduplicates cleanly (new=0 total=1)", "POLL|new=0|total=1|" in poll_dup)

        inbox_out = vm1.cmd("vmail fed search ReplyFromBob")
        check("VOS inbox search displays [HPKE E2EE] ack=YES + decrypted body", "[HPKE E2EE] ack=YES" in inbox_out and SECRET_BOB_REPLY in inbox_out)

        # 12. Multi-app isolation & scoped AI agent quota=1 via /bin/u_fed_agent
        AGENT_SECRET = "AGENT_SCOPED_E2EE_MSG_3301"
        ag_out = vm1.cmd(f"vmail fed agent-test bob AgentSubj|{AGENT_SECRET}", timeout=45.0)
        check("u_fed_agent default-deny + VFS ACL + scoped quota=1 PASSED",
              "PASS default_deny_isolation_and_vfs_acl" in ag_out
              and "PASS multi_app_scoped_grant_and_quota" in ag_out
              and "exit=0 faulted=0" in ag_out, ag_out.strip())

        st, inbox_b2 = http_req(ssl_ctx, url_b, "GET", "/v1/pulse/inbox?limit=10", token=bob_tok)
        m_ag = inbox_b2["messages"][-1]
        opened_ag = bob_sc.call(
            "hpke.open",
            {
                "identity_id": bob_id,
                "encapsulated_key": m_ag["encryption_metadata"]["encapsulated_key"],
                "aad": base64.b64encode(aad_ab).decode(),
                "ciphertext": m_ag["ciphertext"],
            },
        )
        pt_ag = base64.b64decode(opened_ag["plaintext"]).decode("utf-8")
        check("Bob receives & decrypts u_fed_agent HPKE message", AGENT_SECRET in pt_ag)
        http_req(ssl_ctx, url_b, "POST", f"/v1/pulse/messages/{m_ag['message_id']}/ack", {"level": "acknowledged"}, token=bob_tok)

        # 13. Offline Queue & Disconnect Recovery (kill tls13_gateway -> send -> restart -> flush!)
        gw_proc.terminate()
        gw_proc.wait(timeout=3)
        OFFLINE_SECRET = "OFFLINE_RECOVERY_MSG_8855"
        off_out = vm1.cmd(f"vmail fed send bob OfflineSubj|{OFFLINE_SECRET}")
        check("Disconnect queues HPKE envelope offline cleanly", "[HPKE E2EE] QUEUED_OFFLINE|HPKE E2EE|" in off_out, off_out.strip())

        gw_proc = start_tls_gw()
        fl_out = vm1.cmd("vmail fed flush")
        check("Reconnect flush delivers queued HPKE message", "FLUSH|sent=1|pending=0|rejected=0" in fl_out, fl_out.strip())

        st, inbox_b3 = http_req(ssl_ctx, url_b, "GET", "/v1/pulse/inbox?limit=10", token=bob_tok)
        m_off = inbox_b3["messages"][-1]
        opened_off = bob_sc.call(
            "hpke.open",
            {
                "identity_id": bob_id,
                "encapsulated_key": m_off["encryption_metadata"]["encapsulated_key"],
                "aad": base64.b64encode(aad_ab).decode(),
                "ciphertext": m_off["ciphertext"],
            },
        )
        pt_off = base64.b64decode(opened_off["plaintext"]).decode("utf-8")
        check("Bob decrypts flushed offline message", OFFLINE_SECRET in pt_off)
        http_req(ssl_ctx, url_b, "POST", f"/v1/pulse/messages/{m_off['message_id']}/ack", {"level": "acknowledged"}, token=bob_tok)

        stats1 = vm1.cmd("vmail fed stats")
        m_shm = re.search(r"shm_maps=(\d+)\s+shm_unmaps=(\d+)", stats1)
        check(
            "VM1 svc_federation zero SHM unmap deficit",
            bool(m_shm and int(m_shm.group(1)) == int(m_shm.group(2)) + 1),
            stats1.strip(),
        )
        mem1 = vm1.cmd("mem")
        check("VM1 zero SHM leak after stats", "SHM: objects=0 pages=0" in mem1)
        vm1.cmd("sync")
        vm1.send("exit\n")
        vm1.close()

        # 14. Cold Reboot VM2 on SAME data.img: persistence + restart recovery + Treaty termination + Identity revocation!
        vm2 = VmSession("VM2", work / "vm2", bootfs, data_img, esp_src)
        vm2.expect("veltrix> ", timeout=120.0)
        check("VM2 svc_federation recovered state from VFS", "[svc:fed] online" in vm2.text())
        vm2.cmd("net cfg 10.0.2.15 10.0.2.2 255.255.255.0")

        st2 = vm2.cmd("vmail fed status")
        check("VM2 preserved bound=1 auth_ok=1 inbox=1 restarts>=1", "bound=1 auth_ok=1" in st2 and "inbox=1" in st2 and "restarts=1" in st2, st2.strip())
        srch2 = vm2.cmd("vmail fed search ReplyFromBob")
        check("VM2 persisted decrypted HPKE inbox survived reboot", SECRET_BOB_REPLY in srch2 and "[HPKE E2EE] ack=YES" in srch2)
        reauth_ok = vm2.cmd("vmail fed reauth")
        check("VM2 Ed25519 reauth succeeds after cold reboot", "REAUTH_OK" in reauth_ok)

        # Terminate Treaty -> send must be rejected (403 -> E_PERM)
        st, _ = http_req(ssl_ctx, url_a, "POST", f"/v1/treaty/agreements/{treaty_id}/terminate", {}, token=op_tok)
        check("Treaty terminated on Node A", st == 200)
        after_term = vm2.cmd("vmail fed send bob AfterTerminate|Should fail 403")
        check("Terminated Treaty rejects VOS send (E_PERM)", "err=-4" in after_term or "permission" in after_term.lower())

        # Identity revoke -> reauth must fail closed (403 -> E_PERM)
        rev_out = vm2.cmd("vmail fed revoke")
        check("vmail fed revoke succeeds", f"REVOKED|{alice_id}" in rev_out)
        reauth_fail = vm2.cmd("vmail fed reauth")
        check("Revoked identity rejected on reauth (E_PERM)", "err=-4" in reauth_fail or "permission" in reauth_fail.lower())
        send_rev = vm2.cmd("vmail fed send bob AfterRevoke|Should fail")
        check("Revoked identity rejected on send (E_PERM)", "err=-4" in send_rev or "permission" in send_rev.lower())

        mem2 = vm2.cmd("mem")
        check("VM2 zero SHM leak", "SHM: objects=0 pages=0" in mem2)
        dmesg2 = vm2.cmd("dmesg")
        check("dmesg contains [svc:fed] audit logs without plaintext", "[svc:fed]" in dmesg2 and SECRET_VOS_MSG not in dmesg2)
        vm2.send("exit\n")
        vm2.close()

        print(f"\nALL PHASE 6.1 E2E CHECKS PASSED ({len(results)}/{len(results)})", flush=True)
        return 0
    finally:
        for obj in (vm1, vm2):
            if obj is not None:
                try:
                    obj.close()
                except Exception:
                    pass
        for srv in (srv_a, srv_b):
            if srv is not None:
                try:
                    srv.shutdown()
                    srv.server_close()
                except Exception:
                    pass
        for proc in (gw_proc, sc_proc, nats_proc):
            if proc is not None and proc.poll() is None:
                try:
                    proc.terminate()
                    proc.wait(timeout=3)
                except Exception:
                    proc.kill()
                    proc.wait()
            if proc is not None and proc.stdout is not None:
                proc.stdout.close()
        shutil.rmtree(tmp, ignore_errors=True)
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
