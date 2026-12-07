#!/usr/bin/env python3
"""Fail when a service on a route-guarded compose network does not run its guard.

nextgsim#580: the D443A stack's dn network cannot be `internal` (Docker drops
routed traffic on an internal bridge, and the UPF routes between the UEs and
the EASes on it), yet nothing on it may have a route off the host. Docker does
not enforce that for a non-internal bridge; each container's route tables do,
so every service on such a network must run the guard. A network opts in with
the label `nextg.route-guard: <guard script, relative to docker/rust>`, and in
every docker/rust/docker-compose*.yml this checks:

1. the guard script exists, and the network sets `enable_ipv6: false` and
   `com.docker.network.bridge.enable_ip_masquerade: "false"`;
2. every service attached to the network bind-mounts the guard script, and
   runs it before its own process: its entrypoint or command, or a script it
   bind-mounts, invokes the guard's mount path (outside a comment), ahead of
   the first `exec` there.

Usage: check-compose-isolation.py [--self-test]
"""

import glob
import os
import sys

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
LABEL = 'nextg.route-guard'
MASQ = 'com.docker.network.bridge.enable_ip_masquerade'


def labels(network):
    raw = (network or {}).get('labels') or {}
    if isinstance(raw, list):
        return dict(x.split('=', 1) if '=' in x else (x, '') for x in raw)
    return raw


def service_networks(service):
    nets = service.get('networks') or []
    return set(nets) if isinstance(nets, (list, dict)) else set()


def mounts(service):
    out = []
    for v in service.get('volumes') or []:
        if isinstance(v, str):
            parts = v.split(':')
            if len(parts) >= 2:
                out.append((parts[0], parts[1]))
        elif isinstance(v, dict) and v.get('source') and v.get('target'):
            out.append((v['source'], v['target']))
    return out


def code(text):
    """`text` without comment lines (a guard named in a comment does not run)."""
    return '\n'.join(l for l in text.split('\n') if not l.lstrip().startswith('#'))


def runs_before_exec(text, path):
    """`path` is invoked in `text` ahead of its first `exec` (nothing after an exec
    runs: it replaces the shell), or `text` has no exec."""
    text = code(text)
    i = text.find(path)
    if i < 0:
        return False
    j = text.find('exec ')
    return j < 0 or i < j


def as_text(value):
    if value is None:
        return ''
    return value if isinstance(value, str) else '\n'.join(str(x) for x in value)


def check(fname, stack, read_file):
    errors = []
    networks = (stack or {}).get('networks') or {}
    guarded = {n: labels(net).get(LABEL) for n, net in networks.items()
               if isinstance(net, dict) and labels(net).get(LABEL)}
    for name, guard in sorted(guarded.items()):
        net = networks[name]
        where = '%s: network %s (%s=%s)' % (fname, name, LABEL, guard)
        if read_file('./' + guard) is None:
            errors.append('%s: the guard %s does not exist' % (where, guard))
        if net.get('enable_ipv6') is not False:
            errors.append('%s does not set enable_ipv6: false' % where)
        if str((net.get('driver_opts') or {}).get(MASQ, '')).lower() != 'false':
            errors.append('%s does not set %s: "false"' % (where, MASQ))
        for sname, service in sorted(((stack or {}).get('services') or {}).items()):
            if not isinstance(service, dict) or name not in service_networks(service):
                continue
            w = '%s: service %s on network %s' % (fname, sname, name)
            targets = [t for s, t in mounts(service)
                       if os.path.normpath(s) == os.path.normpath('./' + guard)]
            if not targets:
                errors.append('%s does not mount its guard %s' % (w, guard))
                continue
            texts = [as_text(service.get('entrypoint')) + '\n' + as_text(service.get('command'))]
            texts += [read_file(s) or '' for s, _ in mounts(service)
                      if s.startswith('.') and s.endswith('.sh')
                      and os.path.normpath(s) != os.path.normpath('./' + guard)]
            if not any(runs_before_exec(t, target) for t in texts for target in targets):
                errors.append('%s mounts %s but never runs it before its process (no '
                              'invocation of %s in its entrypoint, command or scripts)'
                              % (w, guard, ' / '.join(targets)))
    return errors


def self_test():
    guard = 'configs/g.sh'
    net = {'driver': 'bridge', 'enable_ipv6': False,
           'driver_opts': {MASQ: 'false'}, 'labels': {LABEL: guard}}
    entry = 'set -eu\nsh /etc/g.sh eas\nip route replace 10.45.0.0/16 via 10.60.0.2\nexec app\n'
    files = {'./configs/g.sh': 'ip route del default\n', './configs/entry.sh': entry}
    eas = {'entrypoint': ['sh', '/etc/entry.sh'], 'networks': {'dn': {}},
           'volumes': ['./configs/entry.sh:/etc/entry.sh:ro', './configs/g.sh:/etc/g.sh:ro']}
    upf = {'entrypoint': ['sh', '-c'], 'networks': ['core', 'dn'],
           'command': ['iptables -A x && sh /etc/g.sh upf && exec nf-binary'],
           'volumes': ['./configs/g.sh:/etc/g.sh:ro']}
    other = {'networks': ['core']}

    def stack(**services):
        return {'networks': {'dn': dict(net), 'core': {'internal': True}},
                'services': services}
    good = stack(eas=eas, upf=upf, amf=other)
    assert check('c.yml', good, files.get) == [], check('c.yml', good, files.get)
    # An unguarded network needs nothing.
    assert check('c.yml', {'networks': {'core': {}}, 'services': {'x': other}}, files.get) == []
    cases = [
        (stack(eas=dict(eas, volumes=['./configs/entry.sh:/etc/entry.sh:ro']), upf=upf),
         'service eas on network dn does not mount its guard'),
        (stack(eas=eas, upf=dict(upf, command=['exec nf-binary'])),
         'service upf on network dn mounts configs/g.sh but never runs it'),
        (stack(eas=eas, upf=dict(upf, command=['exec nf-binary && sh /etc/g.sh upf'])),
         'service upf on network dn mounts configs/g.sh but never runs it'),
        ({'networks': {'dn': dict(net, enable_ipv6=True)}, 'services': {'eas': eas}},
         'does not set enable_ipv6: false'),
        ({'networks': {'dn': dict(net, driver_opts={})}, 'services': {'eas': eas}},
         'enable_ip_masquerade'),
        ({'networks': {'dn': dict(net, labels={LABEL: 'configs/none.sh'})}, 'services': {}},
         'the guard configs/none.sh does not exist'),
    ]
    for doc, needle in cases:
        errs = check('c.yml', doc, files.get)
        assert any(needle in e for e in errs), (needle, errs)
    # A guard named only in a comment of the entry script does not run.
    commented = dict(files, **{'./configs/entry.sh': '# sh /etc/g.sh eas\nexec app\n'})
    errs = check('c.yml', stack(eas=eas, upf=upf), commented.get)
    assert any('service eas on network dn mounts configs/g.sh but never runs it' in e
               for e in errs), errs
    print('check-compose-isolation self-test: ok')


def main(argv):
    if argv[1:] == ['--self-test']:
        self_test()
        return 0
    if argv[1:]:
        print(__doc__, file=sys.stderr)
        return 2

    def read_file(path):
        full = os.path.normpath(os.path.join(HERE, path))
        if not os.path.isfile(full):
            return None
        with open(full, encoding='utf-8', errors='replace') as f:
            return f.read()
    errors, guarded = [], 0
    for path in sorted(glob.glob(os.path.join(HERE, 'docker-compose*.yml'))):
        with open(path) as f:
            stack = yaml.safe_load(f)
        guarded += sum(1 for n in ((stack or {}).get('networks') or {}).values()
                       if isinstance(n, dict) and labels(n).get(LABEL))
        errors += check(os.path.basename(path), stack, read_file)
    for e in errors:
        print('check-compose-isolation: ' + e, file=sys.stderr)
    if errors:
        return 1
    print('check-compose-isolation: every service on %d route-guarded network(s) runs its '
          'guard' % guarded)
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
