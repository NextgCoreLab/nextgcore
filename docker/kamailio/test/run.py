"""The test of docker/kamailio, run by test.sh in a container without a network.

The three CSCFs and the proxy are started by entrypoint.sh, as in an installation. The
UEs, the HSS, the NRF, the PCF and whoever should get no answer are in here."""
import base64
import glob
import hashlib
import http.server
import json
import os
import re
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time

sys.path.insert(0, "/test")
from hss import Hss, milenage, xor  # noqa: E402

ENTRY = "/opt/ims/entrypoint.sh"
AF = "6b1d7e3c-0000-4000-8000-0000000c5cf0"
USERS = {"999700000000001": "15550001", "999700000000002": "15550002"}
A, B = USERS
passed, failed = 0, []


def check(what, ok, detail=""):
    global passed
    if ok:
        passed += 1
        print("ok  ", what)
    else:
        failed.append(what)
        print("FAIL", what, str(detail)[:1500])


def sh(*cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def until(what, seconds=10):
    end = time.time() + seconds
    while time.time() < end:
        r = what()
        if r:
            return r
        time.sleep(0.05)
    return None


def shut(s):
    """Close a socket in which another thread waits."""
    try:
        s.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass
    s.close()


class Setup:
    """One set of addresses and names."""

    def __init__(self, name, v6, realm, ue, core, other):
        self.name, self.v6, self.realm, self.other = name, v6, realm, other
        self.family = socket.AF_INET6 if v6 else socket.AF_INET
        self.ue = [ue.replace("x", str(i)) for i in (9, 10)]
        self.p, self.i, self.s, self.hss, self.sbi, self.nf = [core.replace("x", str(n)) for n in range(1, 7)]
        self.ue_net = "fd00:46::/64" if v6 else "10.46.0.0/16"
        self.core_net = "fd00:1::/64" if v6 else "10.1.0.0/24"

    def uri(self, a):
        return f"[{a}]" if ":" in a else a

    def env(self, role):
        listen = {"pcscf": self.p, "icscf": self.i, "scscf": self.s, "proxy": self.p}[role]
        return dict(PATH=os.environ["PATH"], VOICE_REALM=self.realm, VOICE_LISTEN_ADDR=listen,
                    VOICE_UE_NETS=self.ue_net, VOICE_CORE_NETS=self.core_net, VOICE_SBI_ADDR=self.sbi,
                    VOICE_AF_INSTANCE_ID=AF, VOICE_NRF_URL="https://nrf:7777", VOICE_PCF_URL="https://pcf:7778",
                    VOICE_TLS_DIR="/tls", VOICE_DNN="ims",
                    **(dict(VOICE_DIAMETER_ID="cx-peer.example.net") if role == "scscf" else {}))

    def network(self):
        sh("ip", "link", "set", "lo", "up", check=True)
        for a in [*self.ue, self.p, self.i, self.s, self.hss, self.sbi, self.nf, self.other]:
            sh("ip", "addr", "replace", a + ("/128" if self.v6 else "/32"), "dev", "lo", *(["nodad"] if self.v6 else []), check=True)
        with open("/etc/hosts", "w") as f:
            f.write("127.0.0.1 localhost\n")
            for n, a in (("pcscf", self.p), ("icscf", self.i), ("scscf", self.s), ("hss", self.hss)):
                f.write(f"{a} {n}.{self.realm}\n")
            f.write(f"{self.nf} nrf pcf\n{self.sbi} pcscf\n")


V4 = Setup("IPv4", False, "ims.mnc070.mcc999.3gppnetwork.org", "10.46.0.x", "10.1.0.x", "192.0.2.1")
V6 = Setup("IPv6", True, "voice.example.net", "fd00:46::x", "fd00:1::x", "2001:db8::1")


def certificates():
    os.makedirs("/tls", exist_ok=True)
    o = lambda *a: sh("openssl", *a, check=True, cwd="/tls")
    o("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-out", "ca.crt", "-subj", "/CN=test", "-days", "2")
    for name, san in (("pcscf", f"DNS:pcscf,URI:urn:uuid:{AF}"), ("nf", "DNS:nrf,DNS:pcf")):
        o("req", "-newkey", "rsa:2048", "-nodes", "-keyout", name + ".key", "-out", name + ".csr", "-subj", "/CN=" + name)
        open("/tls/san", "w").write("subjectAltName=" + san)
        o("x509", "-req", "-in", name + ".csr", "-CA", "ca.crt", "-CAkey", "ca.key", "-CAcreateserial",
          "-out", name + ".crt", "-days", "2", "-extfile", "san")
    open("/tls/nf.pem", "w").write(open("/tls/nf.crt").read() + open("/tls/nf.key").read())
    for f in glob.glob("/tls/*"):
        os.chmod(f, 0o644)


def entry(env, role, **change):
    e = dict(env, VOICE_CHECK="true", VOICE_RUN_DIR="/tmp/check")
    for k, v in change.items():
        if v is None:
            e.pop(k, None)
        else:
            e[k] = v
    return sh(ENTRY, role, env=e, user=1000, group=1000)


def rendering():
    for s in (V4, V6):
        s.network()
        for role in ("pcscf", "icscf", "scscf", "proxy"):
            r = entry(s.env(role), role)
            check(f"{s.name}: {role} is filled in and accepted", r.returncode == 0, r.stderr)
        text = "".join(open(f).read() for f in glob.glob("/tmp/check/*/*.cfg") + glob.glob("/tmp/check/*/*.xml"))
        other = V6 if s is V4 else V4
        check(f"{s.name}: no realm or address of another setting", other.realm not in text and other.p not in text)
    addr = entry(V4.env("pcscf"), "pcscf", VOICE_PCSCF_HOST=V4.p, VOICE_ICSCF_HOST=V4.i, VOICE_SCSCF_HOST="fd00:1::3")
    check("addresses in place of names are accepted", addr.returncode == 0, addr.stderr)
    clear = entry(V4.env("proxy"), "proxy", VOICE_NRF_URL="http://nrf:7777", VOICE_PCF_URL="http://10.1.0.6:7777")
    check("an NRF and a PCF without TLS are accepted", clear.returncode == 0, clear.stderr)
    named = entry(V4.env("proxy"), "proxy", VOICE_NRF_URL="https://10.1.0.5:7777", VOICE_NRF_TLS_NAME="nrf")
    text = open("/tmp/check/proxy/haproxy.cfg").read()
    check("the NRF is dialled at one name and checked against the other", named.returncode == 0
          and " 10.1.0.5:7777 " in text and "verifyhost nrf sni str(nrf)" in text
          and "verifyhost 10.1.0.5" not in text, named.stderr)
    for role, change, word in (
            ("pcscf", dict(VOICE_REALM=None), "VOICE_REALM is not set"),
            ("pcscf", dict(VOICE_REALM='a.b"; exit'), "VOICE_REALM"),
            ("pcscf", dict(VOICE_LISTEN_ADDR="10.1.0.256"), "VOICE_LISTEN_ADDR"),
            ("pcscf", dict(VOICE_LISTEN_ADDR="fd00::1::2"), "VOICE_LISTEN_ADDR"),
            ("pcscf", dict(VOICE_UE_NETS="10.46.0.1/16"), "10.46.0.1/16"),
            ("pcscf", dict(VOICE_UE_NETS="fd00:46::1/64"), "fd00:46::1/64"),
            ("icscf", dict(VOICE_UE_NETS="10.46.0.0"), "10.46.0.0"),
            ("icscf", dict(VOICE_UE_NETS="10.46.0.0/16,"), "VOICE_UE_NETS"),
            ("icscf", dict(VOICE_CORE_NETS=None), "VOICE_CORE_NETS"),
            ("scscf", dict(VOICE_HSS_PORT="70000"), "VOICE_HSS_PORT"),
            ("scscf", dict(VOICE_SCSCF_HOST="a|b"), "VOICE_SCSCF_HOST"),
            ("icscf", dict(VOICE_DIAMETER_ID='a"b'), "VOICE_DIAMETER_ID"),
            ("pcscf", dict(VOICE_AF_INSTANCE_ID="x"), "VOICE_AF_INSTANCE_ID"),
            ("proxy", dict(VOICE_AF_INSTANCE_ID=AF[:-1] + "1"), "certificate does not name"),
            ("proxy", dict(VOICE_PCF_URL="pcf:7777"), "VOICE_PCF_URL"),
            ("proxy", dict(VOICE_NRF_TLS_NAME='a"b'), "VOICE_NRF_TLS_NAME"),
            ("proxy", dict(VOICE_TLS_DIR="/nowhere"), "not readable"),
            ("other", {}, "say pcscf")):
        r = entry(V4.env(role if role != "other" else "pcscf"), role, **change)
        check(f"refused: {role} {change}", r.returncode == 1 and word in r.stderr, r.stderr)


class Core:
    """The CSCFs, the proxy, the HSS, the NRF and the PCF."""

    def __init__(self, s, roles=("icscf", "scscf", "proxy", "pcscf")):
        self.s, self.log, self.requests, self.proc = s, [], [], {}
        self.hss = Hss(s.family, s.hss, s.realm, USERS, f"sip:scscf.{s.realm}:6060")
        core = self

        class Nf(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def handle_all(self):
                body = self.rfile.read(int(self.headers.get("content-length") or 0))
                core.requests.append((self.command, self.path, body.decode(), dict(self.headers)))
                code, out, extra = 204, b"", {}
                if self.path.endswith("/oauth2/token"):
                    code, out = 200, b'{"access_token":"T0KEN","token_type":"Bearer","expires_in":3600}'
                elif self.command == "PUT":
                    code, out = 201, b'{"heartBeatTimer":60}'
                elif self.path.endswith("/app-sessions"):
                    n = sum(1 for r in core.requests if r[:2] == ("POST", self.path))
                    code, out = 201, body
                    extra = {"Location": f"https://pcf:7778{self.path}/{n}"}
                elif self.command == "PATCH":
                    code, out = 200, b"{}"
                self.send_response(code)
                for k, v in extra.items():
                    self.send_header(k, v)
                if out:
                    self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

            do_GET = do_PUT = do_POST = do_PATCH = do_DELETE = handle_all

            def log_message(self, *a):
                pass

        self.web = http.server.ThreadingHTTPServer(("127.0.0.1", 7000), Nf)
        threading.Thread(target=self.web.serve_forever, daemon=True).start()
        a = s.uri(s.nf)
        open("/tmp/nf.cfg", "w").write(f"""
defaults
  mode http
  timeout connect 3s
  timeout client 60s
  timeout server 60s
frontend nf
  bind {a}:7777 ssl crt /tls/nf.pem ca-file /tls/ca.crt verify required alpn h2
  bind {a}:7778 ssl crt /tls/nf.pem ca-file /tls/ca.crt verify required alpn h2
  default_backend b
backend b
  server b 127.0.0.1:7000
""")
        self.nf = subprocess.Popen(["haproxy", "-db", "-f", "/tmp/nf.cfg"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(0.5)
        for r in roles:
            self.start(r)
        check(f"{s.name}: the P-CSCF registers at the NRF through the proxy",
              until(lambda: [x for x in self.requests if x[0] == "PUT" and x[1].endswith(AF)], 20), self.text())
        reg = json.loads(next(x for x in self.requests if x[0] == "PUT")[2])
        check(f"{s.name}: as type AF", reg["nfType"] == "AF" and reg["nfInstanceId"] == AF, reg)
        time.sleep(3)

    def start(self, role):
        p = subprocess.Popen([ENTRY, role], env=self.s.env(role), user=1000, group=1000, text=True,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, errors="replace")
        self.proc[role] = p

        def read():
            for line in p.stdout:
                self.log.append(line)
        threading.Thread(target=read, daemon=True).start()

    def text(self):
        return "".join(self.log)

    def stop(self, role):
        p = self.proc.pop(role)
        p.send_signal(signal.SIGTERM)
        try:
            return p.wait(15)
        except subprocess.TimeoutExpired:
            p.kill()
            return "no end"

    def n5(self, what):
        """The requests of Npcf_PolicyAuthorization (TS 29.514 clause 5.3)."""
        form = {"create": ("POST", r"/app-sessions$"), "change": ("PATCH", r"/app-sessions/\d+$"),
                "delete": ("POST", r"/app-sessions/\d+/delete$")}[what]
        return [r for r in list(self.requests) if r[0] == form[0] and re.search(form[1], r[1])]

    def close(self):
        for r in list(self.proc):
            rc = self.stop(r)
            check(f"{self.s.name}: {r} ends at SIGTERM", rc in (0, 143, -signal.SIGTERM), rc)
        self.nf.kill()
        self.nf.wait()
        self.web.shutdown()
        self.web.server_close()
        shut(self.hss.listener)


def start_line(m):
    return m.split("\r\n", 1)[0]


def code(m):
    return int(m.split(" ", 2)[1]) if m and m.startswith("SIP/2.0") else None


def hdr(m, name):
    return re.findall(rf"(?im)^{name}:[ \t]*(.*?)\r?$", m.split("\r\n\r\n")[0])


class Ue:
    def __init__(self, s, n, port=5070):
        self.s, self.imsi, self.addr, self.port = s, list(USERS)[n], s.ue[n], port
        self.number = USERS[self.imsi]
        self.sock = socket.socket(s.family, socket.SOCK_DGRAM)
        self.sock.bind((self.addr, port))
        self.at = f"{s.uri(self.addr)}:{port}"
        self.impu = f"sip:+{self.number}@{s.realm}"
        self.cseq, self.seen = 0, []

    def send(self, m):
        self.sock.sendto(m.encode(), (self.s.p, 5060))

    def recv(self, want=lambda m: True, seconds=6):
        end = time.time() + seconds
        while time.time() < end:
            self.sock.settimeout(max(0.01, end - time.time()))
            try:
                m = self.sock.recv(65535).decode()
            except socket.timeout:
                return ""
            self.seen.append(m)
            if code(m) != 100 and want(m):
                return m
        return ""

    def request(self, method, uri, to="", body="", tag="t", call=None, extra="", contact=None, frm=None, via=None, cseq=None, send=True, contact_lines=None):
        self.cseq += 1
        self.branch = "z9hG4bK" + os.urandom(6).hex()
        self.call = call or os.urandom(6).hex()
        via = via or f"Via: SIP/2.0/UDP {self.at};branch={self.branch}\r\n"
        if body:
            extra += "Content-Type: application/sdp\r\n"
        # As RFC 3261 table 2 has it, and as real clients do: none in ACK and BYE.
        contact = "" if method in ("ACK", "BYE") else contact_lines or f"Contact: <{contact or 'sip:ue@' + self.at}>\r\n"
        m = (f"{method} {uri} SIP/2.0\r\n{via}Max-Forwards: 70\r\nFrom: <{frm or self.impu}>;tag={tag}\r\n"
             f"To: {to or '<' + uri + '>'}\r\nCall-ID: {self.call}\r\nCSeq: {cseq or self.cseq} {method}\r\n"
             f"{contact}{extra}Content-Length: {len(body)}\r\n\r\n{body}")
        self.last = ([self.call], [f"{cseq or self.cseq} {method}"])
        if send:
            self.send(m)
        return m

    def final(self, m):
        """The final answer to the last request."""
        return (code(m) or 0) >= 200 and (hdr(m, "Call-ID"), hdr(m, "CSeq")) == self.last

    def register(self, secret=None, auts=False, expires=600, first_only=False, **kw):
        realm, impi = self.s.realm, f"{self.imsi}@{self.s.realm}"
        ident = f'Digest username="{impi}", realm="{realm}", uri="sip:{realm}"'
        call = os.urandom(6).hex()
        done = lambda m: hdr(m, "Call-ID") == [call]
        r = self.request("REGISTER", "sip:" + realm, to=f"<{self.impu}>", call=call,
                         extra=f'Expires: {expires}\r\nAuthorization: {ident}, nonce="", response=""\r\n', **kw)
        if first_only:
            return None
        r = self.recv(done)
        if code(r) != 401:
            return r
        for step in range(2 if auts else 1):
            nonce = re.search('nonce="([^"]+)"', r).group(1)
            raw = base64.b64decode(nonce)
            v = milenage(raw[:16], bytes(6))
            sqn = xor(raw[16:22], v["ak"])
            assert milenage(raw[:16], sqn)["mac_a"] == raw[24:32]
            more, pw = "", secret or v["res"]
            if auts and step == 0:
                ms = (0x900000).to_bytes(6, "big")
                w = milenage(raw[:16], ms, bytes(2))
                more, pw = ', auts="%s"' % base64.b64encode(xor(ms, w["ak_s"]) + w["mac_s"]).decode(), b""
            md5 = lambda b: hashlib.md5(b).hexdigest()
            ha1, ha2 = md5(f"{impi}:{realm}:".encode() + pw), md5(f"REGISTER:sip:{realm}".encode())
            resp = md5(f"{ha1}:{nonce}:00000001:abcd:auth:{ha2}".encode())
            self.request("REGISTER", "sip:" + realm, to=f"<{self.impu}>", call=call, extra=(
                f'Expires: {expires}\r\nAuthorization: {ident}, nonce="{nonce}", response="{resp}", '
                f'algorithm=AKAv1-MD5, cnonce="abcd", qop=auth, nc=00000001{more}\r\n'), **kw)
            r = self.recv(done)
        return r

    def sdp(self, addr=None, port=40000, session=1):
        a = addr or self.addr
        f = "IP6" if ":" in a else "IP4"
        return (f"v=0\r\no=- {session} {session} IN {f} {a}\r\ns=-\r\nc=IN {f} {a}\r\nt=0 0\r\n"
                f"m=audio {port} RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n")

    def answer(self, req, status, body="", tag="b", contact=True):
        h = "".join(f"{n}: {v}\r\n" for n in ("Via", "Record-Route", "From", "Call-ID", "CSeq") for v in hdr(req, n))
        to = hdr(req, "To")[0]
        if ";tag=" not in to:
            to += ";tag=" + tag
        if contact:
            h += f"Contact: <sip:ue@{self.at}>\r\n"
        if body:
            h += "Content-Type: application/sdp\r\n"
        self.send(f"SIP/2.0 {status}\r\n{h}To: {to}\r\nContent-Length: {len(body)}\r\n\r\n{body}")


def call_up(a, b, to, ringing=True):
    """A calls B. Gives what both sides saw."""
    a.request("INVITE", to, body=a.sdp())
    call = a.call
    inv = b.recv(lambda m: m.startswith("INVITE"))
    if not inv:
        return None, a.recv(lambda m: (code(m) or 0) >= 200), call
    if ringing:
        b.answer(inv, "183 Session Progress", b.sdp())
        a.recv(lambda m: code(m) == 183)
    b.answer(inv, "200 OK", b.sdp())
    ok = a.recv(lambda m: code(m) == 200)
    return inv, ok, call


def routes(ok):
    """The route set of the caller."""
    return "".join(f"Route: {r}\r\n" for r in reversed(hdr(ok, "Record-Route")))


def in_dialog(a, method, ok, call, **kw):
    uri = re.search("<([^>]+)>", hdr(ok, "Contact")[0]).group(1)
    return a.request(method, uri, to=hdr(ok, "To")[0], call=call, extra=kw.pop("extra", routes(ok)), **kw)


class Trap:
    """Whatever arrives here was sent where nothing should go."""

    def __init__(self, s):
        self.got, self.socks = [], []
        for fam, a, port in ((socket.AF_INET, "127.0.0.1", 7999), (s.family, s.hss, 7999), (s.family, s.other, 7999),
                             (socket.AF_INET, "127.0.0.1", 5060), (socket.AF_INET, "127.0.0.1", 6060)):
            u = socket.socket(fam, socket.SOCK_DGRAM)
            u.bind((a, port))
            t = socket.socket(fam)
            t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            t.bind((a, port))
            t.listen()
            self.socks += [u, t]
            threading.Thread(target=self.udp, args=(u,), daemon=True).start()
            threading.Thread(target=self.tcp, args=(t,), daemon=True).start()

    def udp(self, u):
        while True:
            try:
                m = u.recv(65535)
            except OSError:
                return
            if not m:
                return
            self.got.append(m)

    def tcp(self, t):
        while True:
            try:
                c, a = t.accept()
            except OSError:
                return
            self.got.append(a)
            c.close()

    def close(self):
        for s in self.socks:
            shut(s)


def keys_in(text, secrets):
    forms = [f for k in secrets for f in (k.hex(), k.hex().upper(), base64.b64encode(k).decode())]
    return [f for f in forms if f in text]


def calls(s):
    n = s.name
    core = Core(s)
    a, b = Ue(s, 0), Ue(s, 1)
    r = a.register()
    first = next((m for m in a.seen if code(m) == 401), "")
    check(f"{n}: A registers", code(r) == 200, (r, core.text()))
    check(f"{n}: B registers", code(b.register()) == 200, core.text())
    check(f"{n}: the HSS gave keys with each challenge", len(core.hss.secrets) >= 6)
    check(f"{n}: the challenge has realm, nonce, algorithm and qop and nothing else",
          re.fullmatch(rf'Digest realm="{re.escape(s.realm)}", nonce="[A-Za-z0-9+/=]+", algorithm=AKAv1-MD5, qop="auth"',
                       (hdr(first, "WWW-Authenticate") or [""])[0]), first)
    check(f"{n}: an old SQN is repaired", code(b.register(auts=True)) == 200 and "resync" in core.hss.seen)
    check(f"{n}: a wrong response is refused", code(Ue(s, 0, 5071).register(secret=b"wrong")) == 403)

    check(f"{n}: the HSS sees the default Origin-Host and the one that was set",
          core.hss.peers == {f"icscf.{s.realm}", "cx-peer.example.net"}, core.hss.peers)
    # Calls and N5
    for to, what in ((b.impu, "sip"), (f"tel:+{b.number}", "tel")):
        posts, dels = len(core.n5("create")), len(core.n5("delete"))
        patches = len(core.n5("change"))
        inv, ok, call = call_up(a, b, to)
        check(f"{n}: a call by {what}:", inv and code(ok) == 200, (ok, core.text()))
        if not inv or code(ok) != 200:
            continue
        check(f"{n}: B sees the identity that A registered", hdr(inv, "P-Asserted-Identity")[:1] == [f"<{a.impu}>"], inv)
        in_dialog(a, "ACK", ok, call, cseq=a.cseq)
        check(f"{n}: the ACK arrives", b.recv(lambda m: m.startswith("ACK")), (ok, core.text()))
        new = core.n5("create")[posts:]
        key = "ueIpv6" if s.v6 else "ueIpv4"
        check(f"{n}: the PCF is asked for both sides, each with its own address, and once",
              sorted(json.loads(x[2])["ascReqData"].get(key, "").lower() for x in new) == sorted(s.ue)
              and len(core.n5("change")) == patches, new)
        check(f"{n}: with a token", all(x[3].get("authorization") == "Bearer T0KEN" for x in new), new)
        check(f"{n}: 100 kbit/s for the audio", all("100" in json.dumps(json.loads(x[2])["ascReqData"]["medComponents"]) for x in new), new)
        in_dialog(a, "BYE", ok, call)
        bye = b.recv(lambda m: m.startswith("BYE"))
        check(f"{n}: the BYE arrives", bye, (a.seen[-1], core.text()))
        if not bye:
            continue
        b.answer(bye, "200 OK")
        check(f"{n}: and is answered", code(a.recv(lambda m: "BYE" in (hdr(m, "CSeq") or [""])[0])) == 200)
        check(f"{n}: both app sessions are deleted at their Location",
              until(lambda: len(core.n5("delete")) == dels + 2), core.requests[-4:])
    return core, a, b


def callbacks(core, a, b):
    s, n = core.s, core.s.name
    inv, ok, call = call_up(a, b, b.impu, ringing=False)
    in_dialog(a, "ACK", ok, call, cseq=a.cseq)
    b.recv(lambda m: m.startswith("ACK"))
    uri = json.loads(core.n5("create")[-1][2])["ascReqData"]["notifUri"]
    check(f"{n}: the callback address is the proxy", uri.startswith("https://pcscf:8443/n5/"), uri)
    path = uri.split(":8443", 1)[1] + "/terminate"
    body = json.dumps(dict(resUri="https://pcf:7778/x", termCause="ALL_SDF_DEACTIVATION"))

    def post(path, *args, source=s.nf):
        # curl is not in the image: openssl has TLS, and haproxy speaks h2 only, so a
        # local haproxy turns HTTP/1.1 into it.
        open("/tmp/cb.cfg", "w").write(f"""
defaults
  mode http
  timeout connect 2s
  timeout client 5s
  timeout server 5s
  retries 0
frontend f
  bind 127.0.0.1:7100
  default_backend b
backend b
  server b {s.uri(s.sbi)}:8443 source {s.uri(source)} ssl ca-file /tls/ca.crt verify required verifyhost pcscf alpn h2 {' '.join(args)}
""")
        p = subprocess.Popen(["haproxy", "-db", "-f", "/tmp/cb.cfg"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            time.sleep(0.5)
            c = http.client.HTTPConnection("127.0.0.1", 7100, timeout=8)
            c.request("POST", path, body, {"Content-Type": "application/json"})
            return c.getresponse().status
        finally:
            p.kill()
            p.wait()

    cert = ("crt", "/tls/nf.pem")
    check(f"{n}: a callback without a certificate is refused", post(path) >= 500)
    check(f"{n}: a callback from the address of a UE is refused", post(path, *cert, source=s.ue[0]) >= 500)
    check(f"{n}: another path is refused", post("/other", *cert) == 404)
    check(f"{n}: a callback for no call is refused", post("/n5/1-1-o/terminate", *cert) == 404)
    check(f"{n}: none of these ended the call", not b.recv(lambda m: m.startswith("BYE"), 1))
    check(f"{n}: the PCF ends the session", post(path, *cert) == 204)
    check(f"{n}: and both UEs get a BYE", b.recv(lambda m: m.startswith("BYE")) and a.recv(lambda m: m.startswith("BYE")))


def hostile(core, a, b):
    """What a UE can write into a SIP message, and where it must not lead."""
    s, n = core.s, core.s.name
    trap = Trap(s)
    places = [("127.0.0.1", 7999), ("127.0.0.1", 8090), ("127.0.0.1", 9001), ("127.0.0.1", 9002),
              (s.uri(s.hss), 3868), (s.uri(s.hss), 7999), (s.uri(s.other), 7999)]
    before = len(core.requests)
    top = f"<sip:mo@pcscf.{s.realm}:5060;lr>"
    final = a.final
    for host, port in places:
        for tp in ("udp", "tcp"):
            at = f"{host}:{port};transport={tp}"
            # Before a call: the Route of the UE is replaced by the one of its registration.
            a.request("INVITE", b.impu, body=a.sdp(), extra=f"Route: {top}\r\nRoute: <sip:x@{at};lr>\r\n")
            inv = b.recv(lambda m: m.startswith("INVITE"))
            if inv:
                b.answer(inv, "486 Busy Here")
            a.recv(final)
            a.request("INVITE", f"sip:x@{at}", body=a.sdp())
            r = a.recv(final)
            check(f"{n}: INVITE to {at} is refused", code(r) in (403, 404, 480, 604), r)
            a.request("BYE", f"sip:x@{at}", to=f"<{b.impu}>;tag=no", extra=f"Route: {top}\r\n")
            check(f"{n}: BYE of no call to {at} is refused", code(a.recv(final)) == 481)
    # In a call: the next hop after the P-CSCF
    inv, ok, call = call_up(a, b, b.impu)
    in_dialog(a, "ACK", ok, call, cseq=a.cseq)
    b.recv(lambda m: m.startswith("ACK"))
    for host, port in places:
        for tp in ("udp", "tcp"):
            at = f"{host}:{port};transport={tp}"
            in_dialog(a, "UPDATE", ok, call, extra=f"Route: {top}\r\nRoute: <sip:x@{at};lr>\r\n")
            check(f"{n}: in a call, a Route to {at} is refused", code(a.recv(final)) == 403)
            in_dialog(a, "UPDATE", ok, call, extra=f"Route: {top}\r\nRoute: <sip:scscf.{s.realm}:6060;lr>\r\nRoute: <sip:x@{at};lr>\r\n")
            check(f"{n}: and behind the S-CSCF too", code(a.recv(final)) == 403)
    scscf = f"Route: <sip:scscf.{s.realm}:6060;lr>\r\n"
    for what, route in (("a Route", f"Route: <sip:scscf.{s.realm}:6060;lr;maddr=127.0.0.1>\r\n"),
                        ("a Route behind the S-CSCF", f"{scscf}Route: <sip:mt@pcscf.{s.realm}:5060;lr;maddr=127.0.0.1>\r\n")):
        in_dialog(a, "UPDATE", ok, call, extra=f"Route: {top}\r\n{route}")
        check(f"{n}: {what} with maddr is refused", code(a.recv(final)) == 403)
    # In a request URI, maddr must have no effect: see the trap.
    for uri, route in ((f"scscf.{s.realm}:6060", f"Route: {top}\r\n"), (f"pcscf.{s.realm}:5060", f"Route: {top}\r\n{scscf}"),
                       (f"{s.uri(b.addr)}:7999", routes(ok))):
        a.request("UPDATE", f"sip:x@{uri};maddr=127.0.0.1", to=hdr(ok, "To")[0], call=call, extra=route)
    a.request("UPDATE", "sip:x@127.0.0.1:7999", to=hdr(ok, "To")[0], call=call, extra=routes(ok))
    check(f"{n}: a request URI that is no UE is refused", code(a.recv(final)) == 403)
    asked = len(core.n5("change")) + len(core.n5("create"))
    in_dialog(a, "UPDATE", ok, call, body=a.sdp(addr=s.other))
    check(f"{n}: an SDP with the address of another is refused", code(a.recv(final)) == 488)
    in_dialog(a, "UPDATE", ok, call, body=a.sdp(port=41000, session=2))
    up = b.recv(lambda m: m.startswith("UPDATE"))
    b.answer(up, "200 OK", b.sdp(addr=s.ue[0], session=2))
    a.recv(final)
    time.sleep(0.5)
    added = core.n5("change") + core.n5("create")
    check(f"{n}: no QoS for a side whose answer names another address", len(added) == asked + 1, added[-3:])
    in_dialog(a, "BYE", ok, call)
    b.answer(b.recv(lambda m: m.startswith("BYE")), "200 OK")
    a.recv(final)
    # Replies to nothing: the second Via
    for host, port in places:
        for tp in ("UDP", "TCP"):
            a.send(f"SIP/2.0 200 OK\r\nVia: SIP/2.0/UDP pcscf.{s.realm}:5060;branch=z9hG4bKx\r\n"
                   f"Via: SIP/2.0/{tp} {host}:{port};branch=z9hG4bKy\r\nFrom: <{a.impu}>;tag=1\r\nTo: <{b.impu}>;tag=2\r\n"
                   f"Call-ID: nothing\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n")
    # The Via of a request
    a.request("REGISTER", "sip:" + s.realm, via="Via: SIP/2.0/UDP 127.0.0.1:7999;branch=z9hG4bKv;received=127.0.0.1\r\n",
              contact="sip:ue@127.0.0.1:7999")
    asked = len(core.hss.seen)
    a.request("REGISTER", "sip:" + s.realm, to=f"<{a.impu}>", contact=f"sip:ue@{b.at}")
    check(f"{n}: a REGISTER with the address of another is refused, and the HSS not asked",
          code(a.recv(final)) == 403 and len(core.hss.seen) == asked)
    # A check that reads one value of a header, and a receiver that reads another.
    def register(lines):
        """The first REGISTER of A with these lines as its Contact: the answer, and did the HSS hear of it."""
        asked = len(core.hss.seen)
        a.register(contact_lines=lines, first_only=True)
        r = a.recv(seconds=1, want=lambda m: (code(m) or 0) >= 200 and hdr(m, "Call-ID") == [a.call])
        return code(r), core.hss.seen[asked:]

    mine, its = f"<sip:ue@{a.at}>", f"<sip:ue@{b.at}>"
    params = ';+sip.instance="<urn:gsma:imei:35-209900-176148-1>";+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel";m="INVITE,BYE"'
    for what, lines in (("one", f"Contact: {mine}"), ("the short name", f"m: {mine}"),
                        ("what a telephone adds, commas in quotes too", f'Contact: "A, B" {mine}{params}'),
                        ("no brackets", f"Contact: sip:ue@{a.at}")):
        r = register(lines + "\r\n")
        check(f"{n}: a REGISTER with one Contact is taken, {what}", r[0] == 401 and "MAR" in r[1], r)
    for what, lines in (
            ("in the same header", f"Contact: {mine}, {its}"),
            ("in the same header, the next line", f"Contact: {mine}\r\n , {its}"),
            ("in the same header without brackets", f"Contact: {mine}, sip:ue@{b.at}"),
            ("in the same header, both without brackets", f"Contact: sip:ue@{a.at},sip:ue@{b.at}"),
            ("in the same header behind quotes", f'Contact: {mine};x="a,\\"", {its}'),
            ("in the same header behind a zero byte", f"Contact: {mine};x\0, {its}"),
            ("in a second header", f"Contact: {mine}\r\nContact: {its}"),
            ("in a second header with the short name", f"Contact: {mine}\r\nm: {its}"),
            ("in two headers with the short name", f"m: {mine}\r\nm: {its}"),
            ("in the quoted name", f'Contact: "{mine}" {its}'),
            ("before the brackets", f"Contact: sip:ue@{b.at} {mine}"),
            ("before a quoted parameter", f'Contact: sip:ue@{b.at};x="{mine}"'),
            ("before quotes in the brackets", f'Contact: <sip:"ue@{a.at}>, {its};x="y')):
        r = register(lines + "\r\n")
        check(f"{n}: a REGISTER with the address of B {what} is refused, and the HSS not asked", r == (403, []), r)
        # The same with the credentials of A and Expires 0
        r = code(a.register(contact_lines=lines + "\r\n", expires=0))
        check(f"{n}: nor does it get to the end of a registration", r in (400, 403), r)
        b.request("INVITE", a.impu, body=b.sdp())
        inv = a.recv(lambda m: m.startswith("INVITE"))
        check(f"{n}: and B still calls with its own identity",
              inv and hdr(inv, "P-Asserted-Identity")[:1] == [f"<{b.impu}>"], inv)
        if inv:
            a.answer(inv, "486 Busy Here")
        b.recv(b.final)
        if code(a.register()) != 200 or code(b.register()) != 200:
            check(f"{n}: both can register again", False)
    for name, value in (("From", f"<{b.impu}>;tag=2"), ("f", f"<{b.impu}>;tag=2"), ("To", f"<{a.impu}>"), ("t", f"<{a.impu}>"),
                        ("Call-ID", "other"), ("CSeq", "9 BYE"), ("Contact", its), ("m", its),
                        ("Content-Type", "text/plain"), ("c", "text/plain"), ("Content-Length", "0"), ("l", "0")):
        text = a.request("INVITE", b.impu, body=a.sdp(), send=False)
        head, body = text.split("\r\n\r\n", 1)
        a.send(f"{head}\r\n{name}: {value}\r\n\r\n{body}")
        got = b.recv(lambda m: m.startswith("INVITE"), seconds=1)
        if got:
            b.answer(got, "486 Busy Here")
        r = code(a.recv(final, seconds=0.5))
        check(f"{n}: an INVITE with a second header {name} does not get to B", not got and r in (None, 400, 403), (r, got))
    a.request("INVITE", b.impu, body=a.sdp(), frm=b.impu)
    check(f"{n}: a call in the name of another is refused", code(a.recv(final)) == 403)
    for m in ("SUBSCRIBE", "MESSAGE", "OPTIONS", "REFER", "NOTIFY", "PUBLISH"):
        a.request(m, b.impu)
        check(f"{n}: {m} is refused", code(a.recv(final)) == 405)
    u = Ue(s, 0, 5075)
    u.request("INVITE", b.impu, body=u.sdp())
    check(f"{n}: a UE that has not registered is refused", start_line(u.recv(u.final)) == "SIP/2.0 403 Register First")
    u.request("REGISTER", "sip:" + s.realm, to=f"<{u.impu}>", extra=f'Expires: 600\r\nAuthorization: Digest '
              f'username="{u.imsi}@{s.realm}", realm="{s.realm}", uri="sip:{s.realm}", nonce="", response=""\r\n')
    check(f"{n}: a UE with an open challenge", code(u.recv(u.final)) == 401)
    u.request("INVITE", b.impu, body=u.sdp())
    check(f"{n}: is refused too", start_line(u.recv(u.final)) == "SIP/2.0 403 Register First")
    # Who may speak to the CSCFs at all
    for src, what in ((s.ue[0], "a UE"), (s.other, "a stranger")):
        for dst, port, role in ((s.i, 4060, "I-CSCF"), (s.s, 6060, "S-CSCF"), (s.p, 5060, "P-CSCF")):
            if src == s.ue[0] and role == "P-CSCF":
                continue
            k = socket.socket(s.family, socket.SOCK_DGRAM)
            k.bind((src, 5099))
            k.settimeout(0.7)
            k.sendto((f"INVITE {b.impu} SIP/2.0\r\nVia: SIP/2.0/UDP {s.uri(src)}:5099;branch=z9hG4bKq\r\nMax-Forwards: 70\r\n"
                      f"From: <{a.impu}>;tag=1\r\nTo: <{b.impu}>\r\nCall-ID: q{port}{src}\r\nCSeq: 1 INVITE\r\n"
                      f"Route: <sip:term@x;lr>\r\nContact: <sip:x@{s.uri(src)}:5099>\r\nContent-Length: 0\r\n\r\n").encode(), (dst, port))
            try:
                got = k.recv(65535)
            except socket.timeout:
                got = b""
            k.close()
            check(f"{n}: the {role} does not answer {what}", not got, got)
    time.sleep(1)
    check(f"{n}: nothing was sent anywhere else", not trap.got, trap.got)
    other = [r for r in core.requests[before:] if "/app-sessions" not in r[1] and "/oauth2/token" not in r[1] and "/nf-instances/" not in r[1]]
    check(f"{n}: nothing of it reached the NRF or the PCF", not other, other)
    trap.close()


def sockets(core):
    s, n = core.s, core.s.name
    out = sh("ss", "-Hlntu").stdout
    mine = {l.split()[4] for l in out.splitlines()}
    show = lambda a: f"[{a}]" if s.v6 else a
    want = {f"{show(s.p)}:5060", f"{show(s.i)}:4060", f"{show(s.s)}:6060", f"{show(s.sbi)}:8443",
            "127.0.0.1:8090", "127.0.0.1:9001", "127.0.0.1:9002"}
    test = {f"{show(s.hss)}:3868", f"{show(s.nf)}:7777", f"{show(s.nf)}:7778", "127.0.0.1:7000"}
    ue = {x for x in mine if re.search(r":507\d$", x)}
    check(f"{n}: they listen on their own addresses, the callback listener and the SBI side on loopback",
          mine - test - ue == want, mine - test - ue ^ want)
    uids = {os.stat(f"/proc/{p}").st_uid for p in os.listdir("/proc") if p.isdigit()
            and b"/opt/kamailio" in open(f"/proc/{p}/cmdline", "rb").read()}
    check(f"{n}: Kamailio runs as a normal user", uids == {1000}, uids)


def keys(core, a):
    """Whatever the form of CK and IK in an answer, the UE gets none of it."""
    s, n = core.s, core.s.name
    core.stop("icscf")
    icscf = socket.socket(s.family, socket.SOCK_DGRAM)
    icscf.bind((s.i, 4060))
    icscf.settimeout(6)
    ck, ik = "c0ffee00c0ffee00c0ffee00c0ffee00", "1ceb00da1ceb00da1ceb00da1ceb00da"
    good = f'Digest realm="{s.realm}", nonce="QUJD", algorithm=AKAv1-MD5, qop="auth"'
    for what, status, heads in (
            ("at the end", "401 U", [f'WWW-Authenticate: {good}, ck="{ck}", ik="{ik}"']),
            ("at the front", "401 U", [f'WWW-Authenticate: Digest ck="{ck}", ik="{ik}", ' + good[7:]]),
            ("in capitals, with blanks", "401 U", [f'WWW-Authenticate: {good}, CK = "{ck}" , Ik= "{ik}"']),
            ("without quotes", "401 U", [f"WWW-Authenticate: {good}, ck={ck}, ik={ik}"]),
            ("on a folded line", "401 U", [f'WWW-Authenticate: {good},\r\n ck="{ck}",\r\n\tik="{ik}"']),
            ("in a second header", "401 U", [f"WWW-Authenticate: {good}", f'WWW-Authenticate: Digest ck="{ck}", ik="{ik}"']),
            ("in the header of a proxy", "407 P", [f'Proxy-Authenticate: {good}, ck="{ck}", ik="{ik}"']),
            ("in a 200", "200 OK", [f'Authentication-Info: ck="{ck}", ik="{ik}"']),
            ("in a challenge without nonce", "401 U", [f'WWW-Authenticate: Digest realm="x", ck="{ck}", ik="{ik}"'])):
        a.seen.clear()
        a.request("REGISTER", "sip:" + s.realm, to=f"<{a.impu}>", extra="Expires: 600\r\n")
        req, peer = icscf.recvfrom(65535)
        h = "".join(f"{x}: {v}\r\n" for x in ("Via", "From", "To", "Call-ID", "CSeq") for v in hdr(req.decode(), x))
        icscf.sendto((f"SIP/2.0 {status}\r\n{h}" + "\r\n".join(heads) + "\r\nContent-Length: 0\r\n\r\n").encode(), peer)
        r = a.recv(a.final)
        seen = "".join(a.seen).lower()
        check(f"{n}: keys {what}: the UE gets the answer", code(r) == int(status[:3]), r)
        check(f"{n}: keys {what}: and no key", ck not in seen and ik not in seen and not re.search(r"\b[ci]k\s*=", seen), r)
        if "nonce=" in heads[0] and status.startswith("401"):
            check(f"{n}: keys {what}: and the challenge", hdr(r, "WWW-Authenticate") == [good], r)
    icscf.close()
    log = core.text()
    check(f"{n}: and no key is in a log", ck not in log and ik not in log)


def logs(core, a):
    s, n = core.s, core.s.name
    # Kamailio writes a message that it cannot read into its log, whole.
    a.send(f"INVITE {a.impu} SIP/2.0\r\nVia: broken\r\nFrom: {a.impu}\r\nCall-ID: zzz\r\n\r\n")
    a.send("nonsense sip:+15550001@x\r\n 1(1) ERROR: <core> [+15550001:1]: f(): x\r\n\r\n")
    check(f"{n}: a fault of Kamailio is in the log, with its place only",
          until(lambda: re.search(r"(?m)^pcscf: ERROR <core> [\w/.]+:\d+$", core.text()), 5), core.text())
    log = core.text()
    check(f"{n}: our own lines are in the log", "pcscf: refused: the next hop of a UE is not the S-CSCF" in log, log)
    bad = [w for w in [*USERS, *USERS.values(), "SIP/2.0", "sip:", "tel:", "Call-ID", "nonce", "T0KEN", a.addr + ":"] if w in log]
    check(f"{n}: no message, number or token in a log", not bad, bad)
    check(f"{n}: no key in a log", not keys_in(log, core.hss.secrets))
    check(f"{n}: no key was sent to a UE", not keys_in("".join(a.seen), core.hss.secrets))
    check(f"{n}: Kamailio reports no fault of its own",
          not (bad := [l for l in core.log if re.search(r"^\w+: (BUG|ALERT) | core/mem/", l)]), bad[:10])


def main():
    certificates()
    rendering()
    for s in (V4, V6):
        s.network()
        core, a, b = calls(s)
        callbacks(core, a, b)
        sockets(core)
        hostile(core, a, b)
        logs(core, a)
        keys(core, a)
        core.close()
        for u in (a, b):
            u.sock.close()
        if os.environ.get("SHOW_LOG"):
            print("".join(f"  | {l}" for l in core.log))
    print(f"{passed} ok, {len(failed)} failed")
    for f in failed:
        print("  failed:", f)
    return 1 if failed else 0


if __name__ == "__main__":
    import http.client
    sys.exit(main())
