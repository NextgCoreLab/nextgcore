"""An HSS for the test: the four Cx requests of TS 29.228 for two users, and the
Milenage of TS 35.206, which the UE of the test uses too."""
import os
import socket
import struct
import threading

VENDOR = 10415
K = bytes.fromhex("465b5ce8b199b49faa5f0a2ee238a6bc")
OP = bytes.fromhex("cdc202d5123e20f62b6d676ac72cb318")
AMF = bytes.fromhex("8000")


def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def xtime(a):
    return ((a << 1) ^ 0x1B) & 255 if a & 128 else a << 1


def sbox():
    box, p, q = [0] * 256, 1, 1
    rol = lambda x, n: ((x << n) | (x >> (8 - n))) & 255
    while True:
        p = p ^ xtime(p)
        q ^= q << 1
        q ^= q << 2
        q ^= q << 4
        q &= 255
        if q & 128:
            q ^= 9
        box[p] = q ^ rol(q, 1) ^ rol(q, 2) ^ rol(q, 3) ^ rol(q, 4) ^ 0x63
        if p == 1:
            box[0] = 0x63
            return box


SBOX = sbox()


def aes(key, block):
    words, rcon = [list(key[i:i + 4]) for i in range(0, 16, 4)], 1
    for i in range(4, 44):
        t = words[i - 1][:]
        if i % 4 == 0:
            t = [SBOX[x] for x in t[1:] + t[:1]]
            t[0] ^= rcon
            rcon = xtime(rcon)
        words.append([a ^ b for a, b in zip(words[i - 4], t)])
    keys = [sum(words[i:i + 4], []) for i in range(0, 44, 4)]
    s = [a ^ b for a, b in zip(block, keys[0])]
    for n in range(1, 11):
        s = [SBOX[s[(i + 4 * (i % 4)) % 16]] for i in range(16)]
        if n < 10:
            s = [xtime(s[c + i]) ^ xtime(s[c + (i + 1) % 4]) ^ s[c + (i + 1) % 4]
                 ^ s[c + (i + 2) % 4] ^ s[c + (i + 3) % 4]
                 for c in range(0, 16, 4) for i in range(4)]
        s = [a ^ b for a, b in zip(s, keys[n])]
    return bytes(s)


def milenage(rand, sqn, amf=AMF):
    opc = xor(aes(K, OP), OP)
    temp = aes(K, xor(rand, opc))
    rot = lambda a, n: a[n:] + a[:n]
    out = lambda r, c: xor(aes(K, xor(rot(xor(temp, opc), r), bytes(15) + bytes([c]))), opc)
    out1 = xor(aes(K, xor(temp, rot(xor((sqn + amf) * 2, opc), 8))), opc)
    f2 = out(0, 1)
    return dict(mac_a=out1[:8], mac_s=out1[8:], res=f2[8:], ak=f2[:6],
                ck=out(4, 2), ik=out(8, 4), ak_s=out(12, 8)[:6])


# Test set 1 of TS 35.208.
_v = milenage(bytes.fromhex("23553cbe9637a89d218ae64dae47bf35"),
              bytes.fromhex("ff9bb4d0b607"), bytes.fromhex("b9b9"))
assert (_v["mac_a"].hex(), _v["res"].hex(), _v["ck"].hex(), _v["ik"].hex()) == (
    "4a9ffac354dfafb3", "a54211d5e3ba50bf",
    "b40ba9a3c58b2a05bbf0d987b21bf8cb", "f769bcd751044604127672711c6d3441")


def avp(code, data, vendor=0):
    if isinstance(data, str):
        data = data.encode()
    if isinstance(data, int):
        data = struct.pack(">I", data)
    size = 8 + (4 if vendor else 0) + len(data)
    return (struct.pack(">IB", code, 0xC0 if vendor else 0x40) + size.to_bytes(3, "big")
            + (struct.pack(">I", vendor) if vendor else b"") + data + bytes(-size % 4))


def parse(b):
    out = {}
    while b:
        code, flags = struct.unpack(">IB", b[:5])
        size = int.from_bytes(b[5:8], "big")
        out[code] = b[12 if flags & 128 else 8:size]
        b = b[size + (-size % 4):]
    return out


class Hss:
    def __init__(self, family, addr, realm, users, scscf):
        self.realm, self.users, self.scscf = realm, users, scscf
        self.sqn, self.registered, self.secrets, self.seen, self.peers = 0x1000, set(), set(), [], set()
        s = socket.socket(family)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((addr, 3868))
        s.listen()
        self.listener = s
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            try:
                c, _ = self.listener.accept()
            except OSError:
                return
            threading.Thread(target=self.serve, args=(c,), daemon=True).start()

    def serve(self, c):
        buf = b""
        while True:
            try:
                data = c.recv(65536)
            except OSError:
                return
            if not data:
                return
            buf += data
            while len(buf) >= 20 and len(buf) >= int.from_bytes(buf[1:4], "big"):
                size = int.from_bytes(buf[1:4], "big")
                msg, buf = buf[:size], buf[size:]
                if msg[4] & 0x80:
                    c.sendall(self.answer(msg))

    def owner(self, impu):
        for imsi, number in self.users.items():
            if impu.split(";")[0] in (f"sip:{imsi}@{self.realm}", f"sip:+{number}@{self.realm}", f"tel:+{number}"):
                return imsi
        return None

    def profile(self, imsi):
        ids = "".join(
            f"<PublicIdentity><BarringIndication>{barred}</BarringIndication><Identity>{i}</Identity></PublicIdentity>"
            for i, barred in ((f"sip:{imsi}@{self.realm}", 1), (f"sip:+{self.users[imsi]}@{self.realm}", 0),
                              (f"tel:+{self.users[imsi]}", 0)))
        return (f'<?xml version="1.0" encoding="UTF-8"?><IMSSubscription><PrivateID>{imsi}@{self.realm}</PrivateID>'
                f"<ServiceProfile>{ids}</ServiceProfile></IMSSubscription>")

    def vector(self, item):
        auth = parse(item).get(610)
        if auth:
            v = milenage(auth[:16], bytes(6), bytes(2))
            sqn = xor(auth[16:22], v["ak_s"])
            if milenage(auth[:16], sqn, bytes(2))["mac_s"] == auth[22:30]:
                self.sqn = int.from_bytes(sqn, "big")
                self.seen.append("resync")
        self.sqn += 32
        rand, sqn = os.urandom(16), self.sqn.to_bytes(6, "big")
        v = milenage(rand, sqn)
        self.secrets |= {v["ck"], v["ik"], v["res"]}
        autn = xor(sqn, v["ak"]) + AMF + v["mac_a"]
        return avp(607, 1, VENDOR) + avp(612, avp(613, 1, VENDOR) + avp(608, "Digest-AKAv1-MD5", VENDOR)
            + avp(609, rand + autn, VENDOR) + avp(610, v["res"], VENDOR)
            + avp(625, v["ck"], VENDOR) + avp(626, v["ik"], VENDOR), VENDOR)

    def answer(self, msg):
        cmd = int.from_bytes(msg[5:8], "big")
        q = parse(msg[20:])
        imsi = q.get(1, b"").decode().split("@")[0]
        impu = q.get(601, b"").decode()
        result, experimental, body = 2001, 0, b""
        if cmd == 257:
            self.peers.add(q[264].decode())
            body = (avp(257, b"\0\1\x7f\0\0\1") + avp(266, 0) + avp(269, "test") + avp(265, VENDOR)
                    + avp(260, avp(266, VENDOR) + avp(258, 16777216)))
        elif cmd in (300, 301, 302, 303):
            self.seen.append({300: "UAR", 301: "SAR", 302: "LIR", 303: "MAR"}[cmd])
            user = imsi if imsi in self.users else self.owner(impu)
            if user is None or (cmd == 300 and self.owner(impu) != imsi):
                experimental = 5001
            elif cmd == 302 and user not in self.registered:
                experimental = 5003
            elif cmd == 300 and user not in self.registered:
                # DIAMETER_FIRST_REGISTRATION: no S-CSCF is assigned yet, so its name is not
                # given as such, but as the one to choose (TS 29.228 clauses 6.1.1.1 and 6.7).
                experimental = 2001
                body = avp(603, avp(602, self.scscf, VENDOR), VENDOR)
            elif cmd in (300, 302):
                experimental = 2002 if cmd == 300 else 0
                body = avp(602, self.scscf, VENDOR)
            elif cmd == 303:
                body = avp(1, q[1]) + avp(601, q[601], VENDOR) + self.vector(q[612])
            else:
                kind = int.from_bytes(q[614], "big")
                body = avp(1, f"{user}@{self.realm}")
                if kind in (0, 1, 2, 3):
                    self.registered.add(user)
                    body += avp(606, self.profile(user), VENDOR)
                else:
                    self.registered.discard(user)
        out = avp(263, q[263]) if 263 in q else b""
        out += avp(297, avp(266, VENDOR) + avp(298, experimental)) if experimental else avp(268, result)
        out += avp(264, "hss." + self.realm) + avp(296, self.realm)
        if cmd >= 300:
            out += avp(277, 1) + avp(260, avp(266, VENDOR) + avp(258, 16777216))
        out += body
        return (b"\1" + (20 + len(out)).to_bytes(3, "big") + bytes([msg[4] & 0x40]) + msg[5:8] + msg[8:20] + out)
