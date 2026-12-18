#!/usr/bin/env python3
"""Fail unless the D443F UEs log their PDU session at INFO (nextgsim#476).

The demo's evidence names the UE's address from nr-ue's own line,
`PDU Session <n> established with IP <addr>`, an `info!` in the nr-ue binary,
whose log target is `nr_ue`. D443A's UE filter (`info,nr_ue=warn,...`,
docker-compose.demo-d443a.yml) hides it. This renders
docker-compose.demo-d443f.yml with every profile on (its UEs start only when
named, the profile `ues`), takes each UE service's RUST_LOG, and evaluates it
the way tracing-subscriber's EnvFilter (and env_logger) do:

  - the directives are comma-separated; `<level>` alone is the default,
    `<target>=<level>` sets a target, `<target>` alone enables every level;
  - for an event, the directive with the longest target that is a prefix of
    the event's target (a plain string prefix: `nr` matches `nr_ue`) wins,
    else the default, else nothing (`error` only, EnvFilter's empty filter);
  - a span filter (`[...]`) or a regex (`/.../`) cannot be evaluated here and
    fails the check rather than pass it unread.

Each target in TARGETS must be enabled at INFO. --self-test evaluates planted
filters first (D443A's among them), so a check that silently stopped
matching fails.

--render FILE checks the kind overlay instead (deploy/eks/overlays/
demo-d443f-compute-upf rendered by kubectl kustomize): the RUST_LOG of the
`ue` container of the Deployments ue and ue-tenant.

Usage: check-d443f-ue-log.py [--self-test | --render FILE]
"""
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
COMPOSE = 'docker-compose.demo-d443f.yml'
UE_SERVICES = ('ue', 'ue-tenant')
UE_DEPLOYMENTS = ('ue', 'ue-tenant')
# The targets whose INFO lines the demo reads from the UEs: nr-ue's own
# `PDU Session ... established with IP` line and the EEC client's job lines.
TARGETS = ('nr_ue', 'nextgsim_ue')
LEVELS = {'off': 0, 'error': 1, 'warn': 2, 'info': 3, 'debug': 4, 'trace': 5}


class Unreadable(Exception):
    pass


def directives(spec):
    """[(target or None, level)] for a RUST_LOG value."""
    out = []
    for raw in spec.split(','):
        d = raw.strip()
        if not d:
            continue
        if '[' in d or '/' in d:
            raise Unreadable('directive %r has a span filter or regex' % d)
        if '=' in d:
            target, level = d.split('=', 1)
            target, level = target.strip(), level.strip().lower()
            if level not in LEVELS:
                raise Unreadable('directive %r: unknown level %r' % (d, level))
            out.append((target, LEVELS[level]))
        elif d.lower() in LEVELS:
            out.append((None, LEVELS[d.lower()]))
        else:
            out.append((d, LEVELS['trace']))
    return out


def level_for(spec, target):
    """The most verbose level `spec` enables for events of `target`."""
    best_len, best = -1, None
    default = None
    for t, lvl in directives(spec):
        if t is None:
            default = lvl
        elif target.startswith(t) and len(t) >= best_len:
            best_len, best = len(t), lvl
    if best is not None:
        return best
    return default if default is not None else LEVELS['error']


def problems(spec):
    """Why `spec` does not admit every TARGET at INFO (empty: it does)."""
    out = []
    try:
        for t in TARGETS:
            if level_for(spec, t) < LEVELS['info']:
                out.append('target %s is below info' % t)
    except Unreadable as e:
        out.append(str(e))
    return out


def self_test():
    cases = [
        ('info', True),
        ('debug', True),
        ('info,hyper=warn', True),
        ('warn,nr_ue=info,nextgsim_ue=info', True),
        ('info,nr_ue', True),
        # D443A's filter: nr_ue at warn hides the PDU session line.
        ('info,nr_ue=warn,nextgsim_ue::rrc=warn', False),
        ('warn', False),
        ('', False),
        ('info,nr_ue=off', False),
        ('info,nr=warn', False),
        ('info,nextgsim_ue=error', False),
        ('info,nr_ue[span]=info', False),
        ('info,nr_ue=loud', False),
    ]
    bad = [(s, want) for s, want in cases if (not problems(s)) != want]
    for s, want in bad:
        print('check-d443f-ue-log: self-test: %r should be %s' % (s, 'admitted' if want else 'refused'))
    if bad:
        return 1
    print('check-d443f-ue-log: self-test: %d planted filters judged right' % len(cases))
    return 0


def judge(where, spec):
    """Print the verdict on one UE's RUST_LOG; 0 when it admits every target."""
    if spec is None:
        print('check-d443f-ue-log: %s: RUST_LOG is not set' % where)
        return 1
    why = problems(spec)
    if why:
        print('check-d443f-ue-log: %s: RUST_LOG=%r: %s' % (where, spec, '; '.join(why)))
        return 1
    print('check-d443f-ue-log: %s: RUST_LOG=%r admits %s at info'
          % (where, spec, ', '.join(TARGETS)))
    return 0


def check_render(path):
    import yaml  # only here: the compose check needs no PyYAML
    deps = {d['metadata']['name']: d for d in yaml.safe_load_all(open(path))
            if isinstance(d, dict) and d.get('kind') == 'Deployment'}
    rc = 0
    for name in UE_DEPLOYMENTS:
        cs = [c for c in (((deps.get(name) or {}).get('spec') or {}).get('template') or {})
              .get('spec', {}).get('containers') or [] if c.get('name') == 'ue']
        if len(cs) != 1:
            print('check-d443f-ue-log: %s: no Deployment %s with one container ue' % (path, name))
            rc = 1
            continue
        env = {e.get('name'): e.get('value') for e in cs[0].get('env') or []}
        rc |= judge('Deployment/%s' % name, env.get('RUST_LOG'))
    return rc


def main(argv):
    if argv[1:] == ['--self-test']:
        return self_test()
    if len(argv) == 3 and argv[1] == '--render':
        return check_render(argv[2])
    if argv[1:]:
        print('usage: check-d443f-ue-log.py [--self-test | --render FILE]', file=sys.stderr)
        return 2
    env = dict(os.environ, COMPOSE_PROFILES='*')
    model = json.loads(subprocess.run(
        ['docker', 'compose', '-f', COMPOSE, 'config', '--format', 'json'],
        cwd=HERE, env=env, check=True, capture_output=True, text=True).stdout)
    services = model.get('services', {})
    rc = 0
    for name in UE_SERVICES:
        if name not in services:
            print('check-d443f-ue-log: %s: no service %s' % (COMPOSE, name))
            rc = 1
            continue
        rc |= judge(name, (services[name].get('environment') or {}).get('RUST_LOG'))
    return rc


if __name__ == '__main__':
    sys.exit(main(sys.argv))
