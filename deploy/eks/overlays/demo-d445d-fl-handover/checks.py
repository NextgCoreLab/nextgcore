#!/usr/bin/env python3
"""Checks of demo d445d-fl-handover (nextgsim#481): an FL round survives an N2
handover.

    checks.py ARM DIR      the arm's checks on its captures; exit 0, 1 or 3
    checks.py --self-test  every control fails its own named check

DIR holds kubelet-stamped logs (`kubectl logs --timestamps`) af.log, upf.log,
amf.log, nef.log, gnb-west.log, gnb-east.log, ue-3.log; n3.pcap, a full-packet
capture of UDP 2152 in the UPF pod's network namespace; ue-ips.txt (`ue3 <ip>`);
gnb-ips.txt (`west <ip>`, `east <ip>`: the N3 addresses); meta.txt; and, for arm
dl-blocked, dl-block.txt.

The checks of an arm run in the order of ARMS. An arm that must fail holds only
if its named check is the FIRST to fail. Exit 3 is "inconclusive": the arm could
not be set up, which is neither a pass nor a failure.

Clocks: af.log, upf.log and n3.pcap come from one pod, so they share a clock.
The other logs may be stamped by other nodes, so nothing is ordered across them.
"""
import importlib.util
import os
import re
import struct
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))


def _d445a():
    """D445A's checks: the log reader, the join lines and the scorecard are its."""
    spec = importlib.util.spec_from_file_location(
        'd445a_checks', os.path.join(HERE, '..', 'demo-d445a-fl-t8', 'checks.py'))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


A = _d445a()
KEY = r'\[demo:d445d-fl-handover\] '
GTPU_PORT = 2152
GPDU = 255
SYN = 0x02
UPDATE, GLOBAL_MODEL = 3, 2
FRAME_HEADER = 9
MEMBERS = ('ue1', 'ue2', 'ue3')
LOGS = ('af.log', 'upf.log', 'amf.log', 'nef.log', 'gnb-west.log', 'gnb-east.log', 'ue-3.log')

ARMS = {
    # arm: (its checks in order, the check that must be the first to fail and
    # what it must say, so that a check that fails for another reason is no pass)
    'handover': (['captures', 'joins', 'held', 'handover', 'round4', 'early_via_west', 'round4_via_east',
                  'round5',
                  'round5_via_east', 'one_connection', 'no_loc', 'scorecard'], None, None),
    'no-handover': (['captures', 'joins', 'held', 'no_handover', 'round4', 'all_via_west',
                     'one_connection', 'no_loc', 'scorecard'], None, None),
    'rolling': (['captures', 'joins', 'not_held', 'handover', 'every_round', 'one_switch',
                 'one_connection', 'no_loc', 'scorecard'], None, None),
    'no-hold': (['captures', 'joins', 'not_held', 'handover', 'round4', 'early_via_west',
                 'round4_via_east'], 'round4_via_east', r'round 4 via west$'),
    'dl-blocked': (['captures', 'joins', 'held', 'handover', 'round4', 'early_via_west',
                    'round4_via_east', 'dl_block', 'round5'], 'round5',
                   r'updates=2 from=ue1,ue2 .*straggler_timeout round=5 member=ue3$'),
}


class Inconclusive(Exception):
    pass


# --- the N3 capture -----------------------------------------------------------

def _ipv4(b):
    """(protocol, src, dst, payload, fragment?) of an IPv4 packet, or None."""
    if len(b) < 20 or b[0] >> 4 != 4:
        return None
    ihl, tot = (b[0] & 0xf) * 4, struct.unpack('>H', b[2:4])[0]
    if ihl < 20 or tot < ihl or len(b) < tot:
        return None
    frag = struct.unpack('>H', b[6:8])[0] & 0x3fff
    dot = lambda x: '.'.join(map(str, x))
    return b[9], dot(b[12:16]), dot(b[16:20]), b[ihl:tot], frag != 0


def _gpdu(b):
    """(teid, T-PDU) of a G-PDU (TS 29.281 §5.1), or None for another message."""
    if len(b) < 8 or b[0] >> 5 != 1 or not b[0] & 0x10 or b[1] != GPDU:
        return None
    length, teid = struct.unpack('>HI', b[2:8])
    end = 8 + length
    if len(b) < end:
        return None
    off = 8
    if b[0] & 0x07:               # E, S or PN: the four optional octets are there
        if length < 4:
            return None
        nxt, off = b[11] if b[0] & 0x04 else 0, 12
        while nxt:                # extension headers, in units of 4 octets
            if off >= end or b[off] == 0 or off + 4 * b[off] > end:
                return None
            nxt, off = b[off + 4 * b[off] - 1], off + 4 * b[off]
    return teid, b[off:end]


def read_n3(path):
    """The TCP segments inside the capture's G-PDUs, and how many packets were
    captured only in part. A G-PDU in IP fragments is left out: FL frames are
    smaller than one packet, and one of ue3 that is missing shows as a hole in
    its stream. [dict(t, osrc, odst, teid, src, sport, dst, dport, seq,
    flags, data)], cut."""
    data = open(path, 'rb').read()
    magic = data[:4]
    order = {b'\xd4\xc3\xb2\xa1': '<', b'\x4d\x3c\xb2\xa1': '<',
             b'\xa1\xb2\xc3\xd4': '>', b'\xa1\xb2\x3c\x4d': '>'}.get(magic)
    if order is None or len(data) < 24:
        raise ValueError('not a pcap file')
    unit = 1 if magic in (b'\x4d\x3c\xb2\xa1', b'\xa1\xb2\x3c\x4d') else 1000
    if struct.unpack(order + 'I', data[20:24])[0] != 1:
        raise ValueError('not an Ethernet capture')
    out, cut, off = [], 0, 24
    while off + 16 <= len(data):
        sec, frac, incl, _ = struct.unpack(order + 'IIII', data[off:off + 16])
        pkt = data[off + 16:off + 16 + incl]
        off += 16 + incl
        if pkt[12:14] != b'\x08\x00':
            continue
        outer = _ipv4(pkt[14:])
        if outer is None:
            cut += 1
            continue
        if outer[4] or outer[0] != 17 or len(outer[3]) < 8:
            continue
        g = _gpdu(outer[3][8:])
        inner = _ipv4(g[1]) if g else None
        if inner is None or inner[0] != 6 or inner[4] or len(inner[3]) < 20:
            continue
        tcp = inner[3]
        sport, dport, seq = struct.unpack('>HHI', tcp[:8])
        out.append(dict(t=sec * 10**9 + frac * unit, osrc=outer[1], odst=outer[2], teid=g[0],
                        src=inner[1], sport=sport, dst=inner[2], dport=dport, seq=seq,
                        flags=tcp[13], data=tcp[(tcp[12] >> 4) * 4:]))
    return out, cut


def frames(segs):
    """The NFL1 frames of one direction of one connection, in order: [dict(type,
    round, t0, t1, segs)], where segs are the segments that first brought its
    bytes. Raises ValueError if the stream has no start or a hole."""
    syn = [s for s in segs if s['flags'] & SYN]
    if not syn:
        raise ValueError('the capture does not have the start of the connection')
    base = (syn[0]['seq'] + 1) & 0xffffffff
    owner, stream = {}, {}
    for s in segs:
        at = (s['seq'] - base) & 0xffffffff
        if s['flags'] & SYN or at >= 1 << 31:
            continue
        for i, byte in enumerate(s['data']):
            if at + i not in stream:
                stream[at + i], owner[at + i] = byte, s
    if stream and max(stream) != len(stream) - 1:
        raise ValueError(f'{max(stream) + 1 - len(stream)} byte(s) of the connection are missing')
    raw, out, off = bytes(stream[i] for i in range(len(stream))), [], 0
    while off + FRAME_HEADER <= len(raw):
        if raw[off:off + 4] != b'NFL1':
            raise ValueError(f'no frame at byte {off}')
        end = off + FRAME_HEADER + struct.unpack('>I', raw[off + 5:off + 9])[0]
        if end > len(raw):
            break
        by = {id(owner[i]): owner[i] for i in range(off, end)}
        times = [s['t'] for s in by.values()]
        out.append(dict(type=raw[off + 4], t0=min(times), t1=max(times), segs=list(by.values()),
                        round=struct.unpack('>I', raw[off + 9:off + 13])[0] if raw[off + 4] != 1 else None))
        off = end
    return out


# --- the run ------------------------------------------------------------------

class Run:
    """The captures of one arm, read once."""

    def __init__(self, arm, d):
        self.arm, self.d, self.meta = arm, d, A.meta(d)
        self.log = {n: A.load(d, n) for n in LOGS}
        self.af = self.log['af.log']
        self.held_round = int(self.meta.get('hold_round', '4'))
        ips = A.ue_ips(d).get('ue3', [])
        self.ue3 = ips[-1] if ips else None
        self.gnb = {}
        path = os.path.join(d, 'gnb-ips.txt')
        if os.path.exists(path):
            self.gnb = dict(x.split() for x in open(path).read().splitlines() if len(x.split()) == 2)
        self.west, self.east = self.gnb.get('west'), self.gnb.get('east')
        self.side = {self.west: 'west', self.east: 'east'}
        self.segs, self.cut, self.pcap_error = [], 0, None
        try:
            self.segs, self.cut = read_n3(os.path.join(d, 'n3.pcap'))
        except (OSError, ValueError) as e:
            self.pcap_error = str(e)
        done = A.first(self.af, r'all arms done: ')
        # After its last round the AF closes every connection and the clients
        # reconnect; that is not part of the run.
        self.end = done[0] if done else None

    def ue3_segs(self, uplink):
        me, peer = ('src', 'dst') if uplink else ('dst', 'src')
        port = 'dport' if uplink else 'sport'
        return [s for s in self.segs if s[me] == self.ue3 and s[peer] == A.AF_IP and s[port] == A.AF_PORT
                and (self.end is None or s['t'] < self.end)]

    def ue3_ports(self):
        """ue3's connections by their UE-side port, in order of appearance."""
        return list(dict.fromkeys(s['sport'] for s in self.ue3_segs(True)))

    def ue3_frames(self, uplink):
        ports = self.ue3_ports()
        if not ports:
            raise ValueError(f'no segment of ue3 ({self.ue3}) to the AF in n3.pcap')
        me = 'sport' if uplink else 'dport'
        out = []
        for p in ports:
            segs = [s for s in self.ue3_segs(uplink) if s[me] == p]
            if segs:
                out += frames(segs)
        return out

    def via(self, segs, uplink):
        """The gNBs that carried these segments."""
        return sorted({self.side.get(s['osrc' if uplink else 'odst'], 'another peer') for s in segs})

    def round_done(self, n):
        return A.first(self.af, rf'round={n} done arm=1 rule=\S+ updates=(\d+) from=(\S*) dur_ms=(\d+) mse=(\S+)')

    def switch(self):
        """upfd's lines that move a downlink to gnb-east: [(t, seid, teid)]."""
        rx = rf'Updated data plane session: SEID=(\S+), DL_TEID=0x([0-9a-f]+), gNB={re.escape(str(self.east))}:'
        return [(t, x.group(1), int(x.group(2), 16)) for t, _, x in A.every(self.log['upf.log'], rx)]


# --- the checks: each returns (ok, evidence) -------------------------------------

def captures(run):
    empty = [n for n in LOGS if not run.log[n]]
    if empty:
        return False, f'empty or unstamped: {", ".join(empty)}'
    if run.pcap_error:
        return False, f'n3.pcap: {run.pcap_error}'
    if run.cut:
        return False, f'n3.pcap: {run.cut} packet(s) are cut short'
    if not run.ue3 or not run.west or not run.east or run.west == run.east:
        return False, f'addresses: ue3={run.ue3} west={run.west} east={run.east}'
    n = len(run.ue3_segs(True))
    if not n:
        return False, f'no segment of ue3 ({run.ue3}) to the AF in n3.pcap'
    return True, f'ue3={run.ue3} west={run.west} east={run.east}, {n} uplink segments of ue3'


def joins(run):
    js = [j for j in A.joins(run.af) if run.end is None or j['t'] < run.end]
    first = {}
    for j in js:
        first.setdefault(j['label'], j)
    if sorted(first) != sorted(MEMBERS):
        return False, f'joined: {sorted(first)}'
    if len({j['gpsi'] for j in first.values()}) != 3 or first['ue3']['gpsi'] != A.gpsi(3):
        return False, f'identities: {[(k, j["gpsi"]) for k, j in sorted(first.items())]}'
    if first['ue3']['ip'] != run.ue3 or not first['ue3']['loc']:
        return False, f'ue3 joined from {first["ue3"]["ip"]} with T8 {first["ue3"]["loc"]}'
    return True, f'three identities, ue3 from {run.ue3} with a T8 subscription'


def _hold(run):
    n, log = run.held_round, run.log['ue-3.log']
    return (A.first(log, KEY + rf'round={n} update held'), A.first(log, KEY + rf'round={n} hold released'),
            A.first(log, KEY + rf'round={n} hold (timed out|ended)'))


def held(run):
    a, b, other = _hold(run)
    if other:
        return False, f'the hold was not released: {other[2].group(0)}'
    if not a or not b or b[0] < a[0]:
        return False, f'round {run.held_round}: held={bool(a)} released={bool(b)}'
    walk = A.first(run.log['ue-3.log'], r'Simulated motion started')
    if walk and walk[0] < a[0]:
        return False, 'ue3 started to move before its update was held'
    return True, f'round {run.held_round} held for {(b[0] - a[0]) / 1e9:.1f} s'


def not_held(run):
    a, _, _ = _hold(run)
    return not a, 'an update was held' if a else 'no update was held'


AMF_CHAIN = (r'HandoverRequired \(amf_ue_ngap_id=', r'HandoverRequest forwarded to target association',
             r'HandoverRequestAcknowledge from association', r'HandoverCommand sent to source association',
             r'HandoverNotify from association \d+ \(', r'relocated to target gNB',
             r'PSI 1 handover COMPLETED at the SMF')
RADIO_FAILURE = r'Radio link failure|T304 timer expired|Handover failed: |RRC re-establishment initiated'


def _count(rows, pat):
    return len(A.every(rows, pat))


def handover(run):
    amf, ue = run.log['amf.log'], run.log['ue-3.log']
    bad = A.first(run.log['gnb-west.log'], r'Handover Preparation Failure: .*|Sent Handover Cancel: .*')
    if bad:
        return False, f'preparation failed: {bad[2].group(0)}'
    bad = A.first(ue, RADIO_FAILURE)
    if bad:
        return False, f'ue3: {bad[2].group(0)}'
    n = _count(amf, AMF_CHAIN[0])
    if n != 1:
        return False, f'{n} HandoverRequired at the amf, need 1'
    # Stamps can be equal, so the order is the log's own.
    pos, prev = -1, None
    for pat in AMF_CHAIN:
        pos = next((i for i, (_, m) in enumerate(amf) if i > pos and re.search(pat, m)), None)
        if pos is None:
            return False, f'amf: no "{pat}" after "{prev}"'
        prev = pat
    n = _count(run.log['gnb-east.log'], r'Sent Handover Notify: ')
    if n != 1:
        return False, f'{n} Handover Notify sent by gnb-east, need 1'
    done = A.every(ue, r'Handover successful: ')
    if len(done) != 1:
        return False, f'{len(done)} "Handover successful" at ue3, need 1'
    a, b, _ = _hold(run)
    if a and b and not a[0] < done[0][0] < b[0]:
        return False, 'the handover does not lie inside the hold'
    sw = run.switch()
    if len(sw) != 1:
        return False, f'{len(sw)} downlink switch(es) to gnb-east at the upf, need 1'
    return True, f'one N2 handover, prepared and completed; the upf moved {sw[0][1]} to gnb-east'


def no_handover(run):
    n = (_count(run.log['amf.log'], AMF_CHAIN[0]) + _count(run.log['ue-3.log'], r'Handover successful: ')
         + len(run.switch()))
    return n == 0, f'{n} handover line(s)'


def _full(run, n):
    x = run.round_done(n)
    late = A.first(run.af, rf'straggler_timeout round={n} member=(\S+)')
    if not x:
        return None, f'round {n} never finished' + (f'; {late[2].group(0)}' if late else '')
    ok = x[2].group(1) == '3' and x[2].group(2) == ','.join(MEMBERS) and not late
    return ok, (f'round {n}: updates={x[2].group(1)} from={x[2].group(2)} dur_ms={x[2].group(3)}'
                + (f'; {late[2].group(0)}' if late else ''))


def round4(run):
    ok, ev = _full(run, run.held_round)
    a, b, _ = _hold(run)
    if ok and a and b:
        dur = int(run.round_done(run.held_round)[2].group(3))
        hold = (b[0] - a[0]) / 1e6
        # Two durations, each by one clock; 50 ms for the log stamps.
        if dur < hold - 50:
            return False, f'{ev}: shorter than the hold ({hold:.0f} ms)'
    return bool(ok), ev


def round5(run):
    ok, ev = _full(run, run.held_round + 1)
    return bool(ok), ev


def _one(fr, kind, n):
    got = [f for f in fr if f['type'] == kind and f['round'] == n]
    return got[0] if len(got) == 1 else None


def _updates_via(run, want, side):
    """Whether ue3's Update of every round of `want` came through `side`."""
    fr, said, ok = run.ue3_frames(True), [], True
    for n in want:
        f = _one(fr, UPDATE, n)
        via = run.via(f['segs'], True) if f else ['no single frame']
        ok = ok and via == [side]
        said.append(f'round {n} via {"+".join(via)}')
    return ok, 'updates of ue3: ' + ', '.join(said)


def early_via_west(run):
    return _updates_via(run, range(1, run.held_round), 'west')


def round4_via_east(run):
    return _updates_via(run, [run.held_round], 'east')


def round5_via_east(run):
    f = _one(run.ue3_frames(False), GLOBAL_MODEL, run.held_round + 1)
    if not f:
        return False, f'no global model of round {run.held_round + 1} toward ue3'
    via, teids = run.via(f['segs'], False), {s['teid'] for s in f['segs']}
    want = {t for _, _, t in run.switch()}
    return via == ['east'] and teids == want, (
        f'global model of round {run.held_round + 1} via {"+".join(via)}, TEID '
        f'{[hex(t) for t in sorted(teids)]} (upf: {[hex(t) for t in sorted(want)]})')


def all_via_west(run):
    return _updates_via(run, range(1, int(run.meta.get('rounds', '10')) + 1), 'west')


def one_connection(run):
    ports = run.ue3_ports()
    n = len([j for j in A.joins(run.af) if j['label'] == 'ue3' and (run.end is None or j['t'] < run.end)])
    closed = [x for x in A.every(run.af, r'transport_closed member=ue3') if run.end is None or x[0] < run.end]
    return len(ports) == 1 and n == 1 and not closed, (
        f'ue3: {len(ports)} TCP connection(s), {n} join(s), {len(closed)} close(s) before the end')


def no_loc(run):
    """No loss-of-connectivity report for ue3 but the one its de-registration,
    after the run, must cause: without that one, silence would prove nothing."""
    out = A.first(run.af, r'member_selection excluded=\S+ member=\S+')
    if out and (run.end is None or out[0] < run.end):
        return False, f'the AF excluded a member: {out[2].group(0)}'
    js = [j for j in A.joins(run.af) if j['label'] == 'ue3']
    sub = A.sub_id(js[0]['loc']) if js and js[0]['loc'] else None
    got = [x.group(1) for _, _, x in A.every(
        run.log['nef.log'], rf'T8 delivery sub={re.escape(str(sub))} monitoringType=LOSS_OF_CONNECTIVITY '
                            r'lossOfConnectReason=(\S+)')]
    amf = run.log['amf.log']
    dereg = _count(amf, r'Deregistration Accept sent to UE')
    return dereg == 1 and len(got) == 1, (
        f'{len(got)} report(s) for ue3 {got}, {dereg} de-registration(s) after the run; need 1 and 1')


def every_round(run):
    want = int(run.meta.get('rounds', '10'))
    bad = [ev for ok, ev in (_full(run, n) for n in range(1, want + 1)) if not ok]
    return not bad, f'{want - len(bad)} of {want} rounds with three updates' + (f'; {bad[0]}' if bad else '')


def scorecard(run):
    ok, ev = every_round(run)
    if not ok:
        return False, ev
    sc = A.scorecards(run.af).get('fedavg')
    if not sc:
        return False, 'no scorecard'
    want = run.meta.get('rounds', '10')
    return sc.group(2) == want and sc.group(6) == 'true', (
        f'rounds={sc.group(2)} (={want}) oracle_bit_identical={sc.group(6)}')


def _uplink_sides(run):
    """ue3's uplink segments grouped by the gNB that carried them, in order."""
    runs = []
    for s in sorted(run.ue3_segs(True), key=lambda s: s['t']):
        side = run.via([s], True)[0]
        if not runs or runs[-1][0] != side:
            runs.append((side, []))
        runs[-1][1].append(s)
    return runs


def one_switch(run):
    sides = [side for side, _ in _uplink_sides(run)]
    return sides == ['west', 'east'], f'ue3\'s uplink came through: {" -> ".join(sides)}'


def dl_block(run):
    """The rule that drops the downlink to ue3 was set, before the release, and
    dropped packets. dl-block.txt: state=set|cannot-set, reason=, packets=."""
    rule = {}
    path = os.path.join(run.d, 'dl-block.txt')
    if os.path.exists(path):
        rule = dict(x.split('=', 1) for x in open(path).read().splitlines() if '=' in x)
    if rule.get('state') == 'cannot-set':
        raise Inconclusive(f'cannot set the rule: {rule.get("reason", "no reason given")}')
    n = int(rule.get('packets', '0'))
    ok = rule.get('state') == 'set' and rule.get('before_release') == 'yes' and n > 0
    return ok, (f'state={rule.get("state")} before_release={rule.get("before_release")}, '
                f'{n} packet(s) dropped')


# --- numbers without a limit --------------------------------------------------------

def figures(run):
    """For the record only: how the handover sat in the rounds, and the pause in
    ue3's traffic across it."""
    out, sw = [], run.switch()
    if len(sw) == 1:
        at, best = sw[0][0], None
        for t, _, x in A.every(run.af, r'round=(\d+) arm=1 rule=\S+ participants='):
            done = run.round_done(int(x.group(1)))
            if not done:
                continue
            off = 0 if t <= at <= done[0] else (t - at if at < t else done[0] - at)
            if best is None or abs(off) < abs(best[1]):
                best = (int(x.group(1)), off)
        if best:
            where = 'was open' if best[1] == 0 else (
                f'{"opened" if best[1] > 0 else "had closed"} {abs(best[1]) / 1e6:.1f} ms '
                f'{"later" if best[1] > 0 else "before"}')
            out.append(f'nearest round to the downlink switch: round {best[0]} {where}')
    sides = _uplink_sides(run)
    if [s for s, _ in sides] == ['west', 'east']:
        last, first = sides[0][1][-1]['t'], sides[1][1][0]['t']
        out.append(f'ue3 sent nothing for {(first - last) / 1e6:.1f} ms across the handover')
        ts = [s['t'] for _, segs in sides for s in segs]
        rest = [b - a for a, b in zip(ts, ts[1:]) if a != last]
        if rest:
            out.append(f'its longest other pause: {max(rest) / 1e6:.1f} ms')
    return out


def judge(arm, d):
    """(exit code, printed lines)."""
    names, target, saying = ARMS[arm]
    run, rows, stop = Run(arm, d), [], None
    for name in names:
        try:
            ok, ev = globals()[name](run)
        except Inconclusive as e:
            stop = str(e)
            break
        except ValueError as e:   # a stream that cannot be read
            ok, ev = False, str(e)
        rows.append((name, ok, ev))
        # Nothing after captures can be read without them.
        if name == 'captures' and not ok:
            break
    lines = [f'{"PASS" if ok else "FAIL"} {n}: {ev}' for n, ok, ev in rows]
    if not run.pcap_error and rows[0][1]:
        lines += [f'INFO {x}' for x in figures(run)]
    failed = [n for n, ok, _ in rows if not ok]
    if stop is not None and not failed:
        return 3, lines + [f'ARM {arm}: INCONCLUSIVE, {stop}']
    if target is None:
        code, why = (1, f'failed: {", ".join(failed)}') if failed else (0, 'every check passes')
    elif failed and failed[0] == target and not re.search(saying, dict((n, ev) for n, _, ev in rows)[target]):
        code, why = 1, f'{target} fails, but not in the way this arm is about'
    elif failed and failed[0] == target:
        code, why = 0, f'{target} fails, as it must, and every check before it passes'
    else:
        code, why = 1, f'{target} must be the first check to fail, but {failed[0] if failed else "none"} was'
    return code, lines + [f'ARM {arm}: {"DOES NOT HOLD" if code else "HOLDS"}, {why}']


# --- self-test ------------------------------------------------------------------------

WEST, EAST, UPF, UE3 = '10.128.1.1', '10.128.1.2', '10.128.1.3', '10.45.0.4'
T0 = 1766530800   # 2025-12-23T23:00:00Z


def _ip(proto, src, dst, payload):
    dot = lambda a: bytes(map(int, a.split('.')))
    return struct.pack('>BBHHHBBH', 0x45, 0, 20 + len(payload), 0, 0, 64, proto, 0) + dot(src) + dot(dst) + payload


class Wire:
    """Writes n3.pcap: ue3's FL connection as G-PDUs."""

    def __init__(self):
        self.pkts, self.seq = [], {}

    def tcp(self, t, up, side, data=b'', flags=0x18, port=43000, seq=None, teid=None):
        gnb = {'west': WEST, 'east': EAST}[side]
        key = (up, port)
        at = self.seq.get(key, 0xfffffff0) if seq is None else seq   # wraps during the run
        if seq is None:
            self.seq[key] = (at + len(data) + (1 if flags & SYN else 0)) & 0xffffffff
        ports = (port, A.AF_PORT) if up else (A.AF_PORT, port)
        seg = struct.pack('>HHIIBBHHH', *ports, at, 0, 0x50, flags, 0, 0, 0) + data
        inner = _ip(6, *((UE3, A.AF_IP) if up else (A.AF_IP, UE3)), seg)
        teid = teid if teid is not None else (0x10000 if up else {'west': 1, 'east': 7}[side])
        # An extension header (the PDU Session Container), as the UPF and gNB send.
        gtp = struct.pack('>BBHIHBB', 0x34, GPDU, 8 + len(inner), teid, 0, 0, 0x85) + b'\x01\x00\x09\x00' + inner
        udp = struct.pack('>HHHH', GTPU_PORT, GTPU_PORT, 8 + len(gtp), 0) + gtp
        self.pkts.append((t, _ip(17, *((gnb, UPF) if up else (UPF, gnb)), udp)))

    def frame(self, t, up, side, rnd, **kw):
        payload = struct.pack('>I', rnd) + bytes(1000)
        raw = b'NFL1' + bytes([UPDATE if up else GLOBAL_MODEL]) + struct.pack('>I', len(payload)) + payload
        self.tcp(t, up, side, raw[:600], **kw)     # two segments
        self.tcp(t + 0.0005, up, side, raw[600:], **kw)

    def write(self, path, cut=0):
        with open(path, 'wb') as f:
            f.write(struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 262144, 1))
            for t, p in sorted(self.pkts, key=lambda x: x[0]):
                p = bytes(12) + b'\x08\x00' + p
                sec = int(t)
                f.write(struct.pack('<IIII', T0 + sec, round((t - sec) * 1e6), len(p) - cut, len(p)))
                f.write(p[:len(p) - cut])


def _stamp(s):
    import time
    return time.strftime('%Y-%m-%dT%H:%M:%S', time.gmtime(T0 + int(s))) + f'.{round((s % 1) * 1e6):06d}Z'


def _fixture(arm):
    """(logs, wire, files) of a run of `arm` that went as it should. Times in
    seconds, shorter than the real run's: ue3 joins at 7, the walk starts at 30, the
    handover is at 45."""
    P, Q = '[demo:d445a-fl-t8] ', '[demo:d445d-fl-handover] '
    loc = 'http://nef:7777/3gpp-monitoring-event/v1/d445a-fl-af/subscriptions/nsub'
    moves, holds = arm != 'no-handover', arm in ('handover', 'no-handover', 'dl-blocked')
    rounds = 80 if arm == 'rolling' else 10
    ho, release = 45.5 if arm == 'rolling' else 45.0, 47.0
    log = {n: [] for n in LOGS}
    af, ue = log['af.log'], log['ue-3.log']
    for n in (1, 2, 3):
        af.append((4 + n, f'{P}member_joined member=ue{n} gpsi={A.gpsi(n)} peer=10.45.0.{n + 1}:4{n}000 '
                          f't8=subscribed {loc}{n}'))
    w = Wire()
    w.tcp(6.9, True, 'west', flags=SYN)
    w.tcp(6.91, False, 'west', flags=SYN | 0x10)
    w.tcp(6.92, True, 'west', b'NFL1\x01' + struct.pack('>I', 4) + b'\x03ue3')
    t = 8.0
    for n in range(1, rounds + 1):
        side = 'east' if moves and t > ho else 'west'
        af.append((t, f'{P}round={n} arm=1 rule=fedavg participants=3 selected=ue1,ue2,ue3 excluded=-'))
        lost = arm == 'dl-blocked' and n == 5
        if not lost:
            w.frame(t + 0.01, False, side, n)
        end = t + 0.05
        if holds and n == 4:
            ue += [(t + 0.02, f'{Q}round=4 update held for up to 75 s'), (release, f'{Q}round=4 hold released (nr-cli)')]
            end = release + 0.05
        got = 'ue1,ue2' if lost else 'ue1,ue2,ue3'
        if lost:
            end = t + 90
            af.append((end - 0.01, f'{P}straggler_timeout round=5 member=ue3 after 90000 ms'))
        else:
            w.frame(end - 0.02, True, 'east' if moves and end > ho else 'west', n)
        af.append((end, f'{P}round={n} done arm=1 rule=fedavg updates={got.count(",") + 1} from={got} '
                        f'dur_ms={round((end - t) * 1000)} mse=0.5'))
        if lost:
            break
        t = end + (0.95 if arm == 'rolling' else 0.01)
    if arm != 'dl-blocked':
        af += [(t + 0.1, f'{P}scorecard rule=fedavg seed=480 rounds={rounds} r1_mse=1 last_mse=0.2 local_only_mse=0.4 '
                         'pooled_mse=0.19 last/r1=0.184 last/local=0.465 last/pooled=1.069 oracle_bit_identical=true'),
               (t + 0.2, f'{P}all arms done: canary_rows=0 refused_frames=0 exclusions=0 readmissions=0')]
        # The AF is gone; the client connects again, and later leaves.
        w.tcp(t + 1.3, True, 'east' if moves else 'west', flags=SYN, port=43999)
        log['amf.log'].append((t + 5, 'Deregistration Accept sent to UE 3'))
        log['nef.log'].append((t + 5.1, f'{P}T8 delivery sub=nsub3 monitoringType=LOSS_OF_CONNECTIVITY '
                                        'lossOfConnectReason=6 status=204 to http://x/[redacted]'))
    log['upf.log'].append((5, 'Session added: SEID=0x3, UL_TEID=0x10000'))
    log['nef.log'].append((5, 'ready'))
    log['amf.log'].append((5, 'ready'))
    log['gnb-west.log'].append((5, 'ready'))
    log['gnb-east.log'].append((5, 'ready'))
    if moves:
        ue += [(30, 'Simulated motion started: sim_movement from (35, 0, 0) at 30.0 s after start-up'),
               (ho, 'Handover successful: 0 -> 1')]
        log['amf.log'] += [(ho + i / 1000, m) for i, m in enumerate((
            'HandoverRequired (amf_ue_ngap_id=3, ran_ue_ngap_id=3, type=Intra5gs) source_gnb_id=1',
            'HandoverRequest forwarded to target association 1 for UE 3',
            'HandoverRequestAcknowledge from association 1 (amf_ue_ngap_id=3, admitted 1 sessions)',
            'HandoverCommand sent to source association 2 for UE 3 (1 session(s))',
            'HandoverNotify from association 1 (amf_ue_ngap_id=3, ran_ue_ngap_id=1)',
            'UE 3 relocated to target gNB (association 1)',
            'UE 3: PSI 1 handover COMPLETED at the SMF; the downlink is on the target'))]
        log['gnb-east.log'].append((ho, 'Sent Handover Notify: amf_ue_ngap_id=3, ran_ue_ngap_id=1'))
        log['upf.log'].append((ho, f'Updated data plane session: SEID=0x3, DL_TEID=0x7, gNB={EAST}:2152'))
    files = {'ue-ips.txt': f'ue1 10.45.0.2\nue2 10.45.0.3\nue3 {UE3}\n', 'gnb-ips.txt': f'west {WEST}\neast {EAST}\n',
             'meta.txt': f'arm={arm}\nrounds={rounds}\nhold_round=4\ndeadline_ms=90000\n'}
    if arm == 'dl-blocked':
        files['dl-block.txt'] = 'state=set\nbefore_release=yes\npackets=9\n'
    return log, w, files


def _play(arm, change=None, cut=0):
    """judge() on the arm's fixture after `change(log, wire, files)`."""
    log, w, files = _fixture(arm)
    if change:
        change(log, w, files)
    with tempfile.TemporaryDirectory() as d:
        for n, rows in log.items():
            with open(os.path.join(d, n), 'w') as f:
                f.writelines(f'{_stamp(s)} {m}\n' for s, m in sorted(rows, key=lambda x: x[0]))
        for n, text in files.items():
            with open(os.path.join(d, n), 'w') as f:
                f.write(text)
        if w is not None and w.pkts:
            w.write(os.path.join(d, 'n3.pcap'), cut)
        return judge(arm, d)


def _drop(name, pat):
    def f(log, w, files):
        kept = [x for x in log[name] if not re.search(pat, x[1])]
        assert len(kept) < len(log[name]), (name, pat)
        log[name][:] = kept
    return f


def _sub(name, pat, new):
    def f(log, w, files):
        rows = [(t, re.sub(pat, new, m)) for t, m in log[name]]
        assert rows != log[name], (name, pat)
        log[name][:] = rows
    return f


def _add(name, t, line):
    return lambda log, w, files: log[name].append((t, line))


def _file(name, old, new):
    def f(log, w, files):
        assert old in files[name], (name, old)
        files[name] = files[name].replace(old, new)
    return f


def _move(up, after, before, side):
    """ue3's packets of one direction in a time window, carried by the other gNB."""
    def f(log, w, files):
        a, b = {'west': (EAST, WEST), 'east': (WEST, EAST)}[side]
        enc = lambda x: bytes(map(int, x.split('.')))
        at = 12 if up else 16
        n = 0
        for i, (t, p) in enumerate(w.pkts):
            if after <= t < before and p[at:at + 4] == enc(a):
                w.pkts[i], n = (t, p[:at] + enc(b) + p[at + 4:]), n + 1
        assert n, 'nothing moved'
    return f


def _lose(after, before):
    def f(log, w, files):
        n = len(w.pkts)
        w.pkts[:] = [x for x in w.pkts if not after <= x[0] < before]
        assert len(w.pkts) < n
    return f


def _fragment(after, before):
    def f(log, w, files):
        hit = [i for i, (t, _) in enumerate(w.pkts) if after <= t < before]
        assert hit
        for i in hit:
            t, p = w.pkts[i]
            w.pkts[i] = (t, p[:6] + b'\x20\x00' + p[8:])
    return f


def _second_connection(log, w, files):
    w.tcp(46, True, 'east', flags=SYN, port=43001)


def _cannot_set(log, w, files):
    files['dl-block.txt'] = 'state=cannot-set\nreason=iptables: Permission denied\n'


def self_test():
    n = 0

    def expect(what, got, code, first_fail=None):
        nonlocal n
        rc, lines = got
        fails = [x.split(':')[0][5:] for x in lines if x.startswith('FAIL ')]
        if rc != code or (fails[0] if fails else None) != first_fail:
            print(f'not ok - {what}: exit {rc}, failed {fails}', *lines, sep='\n  ', file=sys.stderr)
            sys.exit(1)
        n += 1
        print(f'ok {n} - {what}')

    for arm, (_, target, _) in ARMS.items():
        expect(f'{arm}: a run as it should be holds', _play(arm), 0, target)

    # Each control breaks one thing, and its own check is the first to fail.
    H = 'handover'
    Q, P = '[demo:d445d-fl-handover] ', '[demo:d445a-fl-t8] '
    controls = [
        ('captures', H, 'an empty log', _drop('gnb-east.log', '.')),
        ('captures', H, 'no capture file', lambda log, w, files: w.pkts.clear()),
        ('captures', H, 'one address for both gNBs', _file('gnb-ips.txt', EAST, WEST)),
        ('captures', H, 'another UE address', _file('ue-ips.txt', UE3, '10.45.0.9')),
        ('joins', H, 'ue2 never joined', _drop('af.log', 'member=ue2 ')),
        ('joins', H, 'ue3 with the identity of ue1', _sub('af.log', r'(member=ue3 gpsi=)\S+', r'\1' + A.gpsi(1))),
        ('joins', H, 'ue3 from another address', _sub('af.log', r'(member=ue3 .*peer=)[\d.]+', r'\g<1>10.45.0.9')),
        ('joins', H, 'ue3 without T8', _sub('af.log', r'(member=ue3 .*)t8=subscribed \S+', r'\1t8=off')),
        ('held', H, 'the hold timed out', _sub('ue-3.log', 'hold released .*', 'hold timed out after 75 s; sending')),
        ('held', H, 'the mode ended the hold', _add('ue-3.log', 20, f'{Q}round=4 hold ended: the mode holds no update')),
        ('held', H, 'never held', _drop('ue-3.log', 'update held')),
        ('held', H, 'the walk started before the hold', _add('ue-3.log', 7.5, 'Simulated motion started: x')),
        ('handover', H, 'two handovers required', _add('amf.log', 46, 'HandoverRequired (amf_ue_ngap_id=3, x')),
        ('handover', H, 'two handovers at the UE', _add('ue-3.log', 46, 'Handover successful: 1 -> 0')),
        ('handover', H, 'never completed', _drop('amf.log', 'COMPLETED')),
        ('handover', H, 'the amf lines out of order',
         lambda log, w, files: (_drop('amf.log', 'HandoverNotify')(log, w, files),
                                _add('amf.log', 44, 'HandoverNotify from association 1 (x')(log, w, files))),
        ('handover', H, 'preparation failed', _add('gnb-west.log', 45, 'Handover Preparation Failure: cause=x')),
        ('handover', H, 'cancelled', _add('gnb-west.log', 45, 'Sent Handover Cancel: ue_id=1')),
        ('handover', H, 'no notify from gnb-east', _drop('gnb-east.log', 'Notify')),
        ('handover', H, 'T304 expired', _add('ue-3.log', 45.1, 'T304 timer expired during handover')),
        ('handover', H, 'radio link failure', _add('ue-3.log', 45.1, 'Radio link failure')),
        ('handover', H, 'a failed handover', _add('ue-3.log', 45.1, 'Handover failed: T304Expired')),
        ('handover', H, 're-established', _add('ue-3.log', 45.1, 'RRC re-establishment initiated: trigger=x')),
        ('handover', H, 'the handover after the release', _sub('ue-3.log', 'Handover successful', 'x')),
        ('handover', H, 'released before the handover',
         lambda log, w, files: (_drop('ue-3.log', 'hold released')(log, w, files),
                                _add('ue-3.log', 44, f'{Q}round=4 hold released (nr-cli)')(log, w, files))),
        ('handover', H, 'the upf did not switch', _drop('upf.log', 'Updated data plane')),
        ('round4', H, 'two updates', _sub('af.log', r'(round=4 done .*)updates=3 from=ue1,ue2,ue3', r'\1updates=2 from=ue1,ue2')),
        ('round4', H, 'a straggler', _add('af.log', 40, f'{P}straggler_timeout round=4 member=ue3 after 1 ms')),
        ('round4', H, 'shorter than the hold', _sub('af.log', r'(round=4 done .*dur_ms=)\d+', r'\g<1>70')),
        ('round4_via_east', H, 'round 4 through gnb-west', _move(True, 46, 47.04, 'west')),
        ('round4_via_east', H, 'half of round 4 through gnb-west', _move(True, 47.029, 47.0303, 'west')),
        ('early_via_west', H, 'round 2 through gnb-east', _move(True, 8.05, 8.1, 'east')),
        ('early_via_west', H, 'a frame in IP fragments', _fragment(8.09, 8.0903)),
        ('early_via_west', H, 'a hole in the capture', _lose(8.09, 8.0903)),
        ('early_via_west', H, 'no start of the connection', _lose(6.8, 6.905)),
        ('round5', H, 'ue3 late in round 5', _sub('af.log', r'(round=5 done .*)updates=3 from=ue1,ue2,ue3', r'\1updates=2 from=ue1,ue2')),
        ('round5_via_east', H, 'round 5 sent to gnb-west', _move(False, 47.05, 47.08, 'west')),
        ('round5_via_east', H, 'another TEID', _sub('upf.log', 'DL_TEID=0x7', 'DL_TEID=0x8')),
        ('one_connection', H, 'a second connection', _second_connection),
        ('one_connection', H, 'a second join', _add('af.log', 46, f'{P}member_joined member=ue3 gpsi={A.gpsi(3)} '
                                                                  f'peer={UE3}:43001 t8=subscribed http://x/nsub9')),
        ('one_connection', H, 'closed in between', _add('af.log', 46, f'{P}transport_closed member=ue3 (eof)')),
        ('no_loc', H, 'a report during the handover', _add('nef.log', 45, f'{P}T8 delivery sub=nsub3 monitoringType='
                                                           'LOSS_OF_CONNECTIVITY lossOfConnectReason=x status=204')),
        ('no_loc', H, 'no report after the de-registration', _drop('nef.log', 'T8 delivery')),
        ('no_loc', H, 'never de-registered', _drop('amf.log', 'Deregistration')),
        ('no_loc', H, 'a member excluded', _add('af.log', 46, f'{P}member_selection excluded={A.gpsi(1)} member=ue1 reason=x')),
        ('scorecard', H, 'another model than the oracle', _sub('af.log', 'identical=true', 'identical=false')),
        ('scorecard', H, 'round 8 with two', _sub('af.log', r'(round=8 done .*)updates=3 from=ue1,ue2,ue3', r'\1updates=2 from=ue1,ue2')),
        ('no_handover', 'no-handover', 'a handover', _add('amf.log', 45, 'HandoverRequired (amf_ue_ngap_id=3, x')),
        ('all_via_west', 'no-handover', 'round 9 through gnb-east', _move(True, 47.35, 47.4, 'east')),
        ('not_held', 'rolling', 'an update held', _add('ue-3.log', 9, f'{Q}round=4 update held for up to 75 s')),
        ('every_round', 'rolling', 'round 40 with two', _sub('af.log', r'(round=40 done .*)updates=3 from=ue1,ue2,ue3', r'\1updates=2 from=ue1,ue2')),
        ('one_switch', 'rolling', 'back to gnb-west', _move(True, 60, 61, 'west')),
        ('one_switch', 'rolling', 'never moved', _move(True, 45, 200, 'west')),
    ]
    for check, arm, what, change in controls:
        expect(f'{check}: {what}', _play(arm, change), 1, check)
    expect('captures: packets cut short', _play(H, cut=10), 1, 'captures')
    seen = {c[0] for c in controls} | {t for _, t, _ in ARMS.values() if t} | {'dl_block'}
    assert seen == {c for names, _, _ in ARMS.values() for c in names}, 'a check without a control'

    # An arm that must fail: another check first, or none at all, is no pass.
    expect('no-hold: round 4 through gnb-east after all', _play('no-hold', _move(True, 8.18, 8.25, 'east')), 1)
    expect('no-hold: every round through gnb-east', _play('no-hold', _move(True, 8, 9, 'east')), 1, 'early_via_west')
    expect('no-hold: round 4 through both', _play('no-hold', _move(True, 8.21, 8.2103, 'east')), 1, 'round4_via_east')
    expect('dl-blocked: round 5 never finished', _play('dl-blocked', _drop('af.log', 'round=5 done')), 1, 'round5')
    expect('dl-blocked: ue1 late as well', _play('dl-blocked', _sub('af.log', 'updates=2 from=ue1,ue2', 'updates=1 from=ue2')),
           1, 'round5')
    expect('no-hold: an earlier check fails', _play('no-hold', _drop('amf.log', 'COMPLETED')), 1, 'handover')
    expect('dl-blocked: round 5 closes with three',
           _play('dl-blocked', lambda log, w, files: (
               _drop('af.log', 'straggler')(log, w, files),
               _sub('af.log', 'updates=2 from=ue1,ue2', 'updates=3 from=ue1,ue2,ue3')(log, w, files))), 1)
    expect('dl_block: the rule dropped nothing', _play('dl-blocked', _file('dl-block.txt', '=9', '=0')), 1, 'dl_block')
    expect('dl_block: set after the release', _play('dl-blocked', _file('dl-block.txt', '=yes', '=no')), 1, 'dl_block')
    expect('dl_block: no record', _play('dl-blocked', lambda log, w, files: files.pop('dl-block.txt')), 1, 'dl_block')
    expect('dl-blocked: the rule cannot be set', _play('dl-blocked', _cannot_set), 3)

    # Not a fault: a retransmission through the other gNB brings nothing new.
    def again(log, w, files):
        t, p = next(x for x in w.pkts if x[0] > 47.0)
        w.pkts.append((t + 0.002, p[:12] + _ip(17, WEST, UPF, b'')[12:20] + p[20:]))
    expect('a retransmitted segment is no second frame', _play(H, again), 0)

    # The numbers: 45.5 lies in the pause between two rounds, 1 s apart.
    def info(arm):
        return [x[5:] for x in _play(arm)[1] if x.startswith('INFO ')]
    got = info('rolling')
    assert len(got) == 3 and re.search(r'round \d+ (opened|had closed) \d+\.\d ms (later|before)', got[0]), got
    gap = float(re.search(r'nothing for ([\d.]+) ms', got[1]).group(1))
    assert abs(gap - 999.5) < 1, got
    assert 'round 4 was open' in info(H)[0], info(H)
    n += 1
    print(f'ok {n} - the figures of rolling and handover')
    print(f'1..{n} all passed')


def main():
    if sys.argv[1:] == ['--self-test']:
        self_test()
        return 0
    if len(sys.argv) != 3 or sys.argv[1] not in ARMS:
        print(f'usage: checks.py {"|".join(ARMS)} DIR | --self-test', file=sys.stderr)
        return 2
    code, lines = judge(sys.argv[1], sys.argv[2])
    print('\n'.join(lines))
    return code


if __name__ == '__main__':
    sys.exit(main())
