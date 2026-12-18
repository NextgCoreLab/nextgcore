#!/usr/bin/env python3
"""An overlay's whole-file copy of a base NF config keeps the base (#2453).

A ConfigMap data value is one string, so an EKS overlay that patches the
`nextgcore-configs` ConfigMap (deploy/eks/overlays/*/) replaces each NF config
it names WHOLE. The copy has to be redone by hand every time the base
(k8s/manifests/configmap.yaml) changes. Three demo overlays missed #2052's
`nrf.nf_set_allowlist` that way, so their NRFs ran less strict than the 6G
profile they sit on.

For every such copy, the check parses both YAML documents. It undoes, in the
copy, each path the overlay file declares with a header comment line:

    # base-diff: <data key> <dotted.path>
    # base-diff: nrf.yaml nrf.sbi.oauth2.cca_trusted_keys_dir

It sets the path to the base's value, or removes it when the base has none.
What is left must equal the base. Then:

  * a difference the file does not declare fails: the copy drifted, or the
    overlay changes something it does not say;
  * a declared path where the copy does not differ fails: the line is stale;
  * a declaration for a data key the file does not patch fails.

Comments and formatting in the copy are not compared, only the parsed config. A
data key the base does not have (a file only the overlay adds) is not a copy,
so it is not compared. A path segment that is a number indexes a list
(`nrf.sbi.server.0.tls`).

Usage: check_overlay_config_copies.py [--root DIR]
       check_overlay_config_copies.py --self-test
Exit 0 when every copy keeps its base; 1 listing every problem otherwise.
"""
import argparse
import copy
import os
import re
import sys
import tempfile

import yaml

BASE = 'k8s/manifests/configmap.yaml'
CONFIGMAP = 'nextgcore-configs'
OVERLAYS = 'deploy/eks/overlays'
DIRECTIVE = re.compile(r'^#\s*base-diff:(.*)$')

_MISSING = object()


def configmap_data(path):
    """The data of the `nextgcore-configs` ConfigMaps in the YAML stream `path`,
    merged; None when there is none."""
    with open(path) as f:
        text = f.read()
    if CONFIGMAP not in text:
        return None
    data = None
    for doc in yaml.safe_load_all(text):
        if (isinstance(doc, dict) and doc.get('kind') == 'ConfigMap'
                and (doc.get('metadata') or {}).get('name') == CONFIGMAP):
            data = dict(data or {}, **(doc.get('data') or {}))
    return data


def directives(path):
    """The `# base-diff:` lines of `path`: ([(data key, segments, line no)], [errors])."""
    found, errors = [], []
    with open(path) as f:
        for n, line in enumerate(f, 1):
            m = DIRECTIVE.match(line.strip())
            if not m:
                continue
            words = m.group(1).split()
            if len(words) != 2 or not all(words[1].split('.')):
                errors.append(f'{path}:{n}: malformed directive, want '
                              f'"# base-diff: <data key> <dotted.path>": {line.strip()}')
                continue
            found.append((words[0], words[1].split('.'), n))
    return found, errors


def _child(node, seg):
    if isinstance(node, dict):
        return node.get(seg, _MISSING)
    if isinstance(node, list) and seg.isdigit() and int(seg) < len(node):
        return node[int(seg)]
    return _MISSING


def get(node, segs):
    for seg in segs:
        node = _child(node, seg)
        if node is _MISSING:
            return _MISSING
    return node


def undo(copy_doc, base_doc, segs):
    """Make `copy_doc` hold the base's value at `segs` (or nothing, as the base).
    Returns False when the path cannot be walked in the copy."""
    want = get(base_doc, segs)
    parent = copy_doc
    for i, seg in enumerate(segs[:-1]):
        nxt = _child(parent, seg)
        if nxt is _MISSING:
            if want is _MISSING:
                return True  # nothing there to remove
            if not isinstance(parent, dict):
                return False
            nxt = parent[seg] = {}
        parent = nxt
    last = segs[-1]
    if isinstance(parent, dict):
        if want is _MISSING:
            parent.pop(last, None)
        else:
            parent[last] = copy.deepcopy(want)
    elif isinstance(parent, list) and last.isdigit() and int(last) < len(parent):
        if want is _MISSING:
            del parent[int(last)]
        else:
            parent[int(last)] = copy.deepcopy(want)
    else:
        return False
    # A parent left empty that the base does not have came with the declared key.
    for i in range(len(segs) - 1, 0, -1):
        node = get(copy_doc, segs[:i])
        if node == {} and get(base_doc, segs[:i]) is _MISSING:
            holder = get(copy_doc, segs[:i - 1]) if i > 1 else copy_doc
            if isinstance(holder, dict):
                holder.pop(segs[i - 1], None)
        else:
            break
    return True


def differences(base_doc, copy_doc, path=''):
    """Every path where `copy_doc` differs from `base_doc`."""
    if isinstance(base_doc, dict) and isinstance(copy_doc, dict):
        out = []
        for k in sorted(set(base_doc) | set(copy_doc), key=str):
            p = f'{path}.{k}' if path else str(k)
            if k not in copy_doc:
                out.append(f'{p} (missing from the copy)')
            elif k not in base_doc:
                out.append(f'{p} (only in the copy)')
            else:
                out += differences(base_doc[k], copy_doc[k], p)
        return out
    if (isinstance(base_doc, list) and isinstance(copy_doc, list)
            and len(base_doc) == len(copy_doc)):
        out = []
        for i, (b, c) in enumerate(zip(base_doc, copy_doc)):
            out += differences(b, c, f'{path}.{i}' if path else str(i))
        return out
    if base_doc != copy_doc:
        return [f'{path or "<root>"} (differs)']
    return []


def check_file(path, base, rel):
    """Problems of one overlay file against the base data `base`."""
    data = configmap_data(path)
    decl, problems = directives(path)
    if data is None:
        problems += [f'{rel}:{n}: base-diff names {key}, but the file patches no '
                     f'{CONFIGMAP} ConfigMap' for key, _, n in decl]
        return problems
    for key, _, n in decl:
        if key not in data:
            problems.append(f'{rel}:{n}: base-diff names {key}, which the file does not patch')
        elif key not in base:
            problems.append(f'{rel}:{n}: base-diff names {key}, which is not in {BASE}')
    for key in sorted(data):
        if key not in base:
            continue  # a file only the overlay adds: no copy to compare
        try:
            copy_doc = yaml.safe_load(data[key])
            base_doc = yaml.safe_load(base[key])
        except yaml.YAMLError as e:
            problems.append(f'{rel}: {key} does not parse: {e}')
            continue
        for k2, segs, n in decl:
            if k2 != key:
                continue
            before = copy.deepcopy(copy_doc)
            if get(copy_doc, segs) == get(base_doc, segs):
                problems.append(f'{rel}:{n}: base-diff {key} {".".join(segs)}: the copy does '
                                f'not differ from {BASE} there; drop the line')
            elif not undo(copy_doc, base_doc, segs):
                problems.append(f'{rel}:{n}: base-diff {key} {".".join(segs)}: no such path '
                                f'in the copy')
                copy_doc = before
        for d in differences(base_doc, copy_doc):
            problems.append(f'{rel}: {key} differs from {BASE} at {d}: rebuild the copy '
                            f'from the base, or declare it with "# base-diff: {key} '
                            f'{d.split(" ")[0]}"')
    return problems


def check(root):
    base = configmap_data(os.path.join(root, BASE))
    if not base:
        return [f'{BASE}: no {CONFIGMAP} ConfigMap']
    problems, checked = [], 0
    for dirpath, _, files in sorted(os.walk(os.path.join(root, OVERLAYS))):
        for name in sorted(files):
            if not name.endswith(('.yaml', '.yml')):
                continue
            path = os.path.join(dirpath, name)
            rel = os.path.relpath(path, root)
            problems += check_file(path, base, rel)
            if configmap_data(path) is not None:
                checked += 1
    return problems, checked


def self_test():
    """Planted overlays: every rule must fire where it should, and only there."""
    base_cm = (
        'kind: ConfigMap\nmetadata:\n  name: nextgcore-configs\ndata:\n'
        '  nrf.yaml: |\n'
        '    nrf:\n'
        '      sbi:\n'
        '        server:\n'
        '          - address: 0.0.0.0\n'
        '            port: 7777\n'
        '      nf_set_allowlist:\n'
        '        - nf_set_id: set001\n'
        '  smf.yaml: |\n'
        '    smf:\n'
        '      mtu: 1400\n'
    )

    def overlay(header, nrf, extra=''):
        return (header + 'kind: ConfigMap\nmetadata:\n  name: nextgcore-configs\ndata:\n'
                '  nrf.yaml: |\n' + ''.join(f'    {line}\n' for line in nrf.splitlines())
                + extra)

    nrf_base = ('nrf:\n  sbi:\n    server:\n      - address: 0.0.0.0\n        port: 7777\n'
                '  nf_set_allowlist:\n    - nf_set_id: set001\n')
    nrf_cca = ('# a comment the check ignores\n'
               'nrf:\n  sbi:\n    server:\n      - {address: 0.0.0.0, port: 7777}\n'
               '    oauth2:\n      cca_trusted_keys_dir: /etc/cca\n'
               '  nf_set_allowlist:\n    - nf_set_id: set001\n')
    nrf_stale = ('nrf:\n  sbi:\n    server:\n      - address: 0.0.0.0\n        port: 7777\n'
                 '    oauth2:\n      cca_trusted_keys_dir: /etc/cca\n')
    cases = {
        # (file, text): expected problem fragments ([] = clean)
        'same/core.yaml': (overlay('', nrf_base), []),
        'declared/core.yaml': (overlay(
            '# base-diff: nrf.yaml nrf.sbi.oauth2.cca_trusted_keys_dir\n'
            '# base-diff: smf.yaml smf.mtu\n', nrf_cca,
            '  smf.yaml: |\n    smf:\n      mtu: 1500\n'
            '  extra.yaml: |\n    only: here\n'), []),
        'removed-declared/core.yaml': (overlay(
            '# base-diff: nrf.yaml nrf.nf_set_allowlist\n', nrf_base.split('  nf_set')[0]), []),
        'list-index/core.yaml': (overlay(
            '# base-diff: nrf.yaml nrf.sbi.server.0.port\n',
            nrf_base.replace('port: 7777', 'port: 7778')), []),
        'drifted/core.yaml': (overlay(
            '# base-diff: nrf.yaml nrf.sbi.oauth2.cca_trusted_keys_dir\n', nrf_stale),
            ['nrf.nf_set_allowlist (missing from the copy)']),
        'undeclared/core.yaml': (overlay('', nrf_cca),
                                 ['nrf.sbi.oauth2 (only in the copy)']),
        'stale-line/core.yaml': (overlay(
            '# base-diff: nrf.yaml nrf.sbi.server.0.port\n', nrf_base),
            ['does not differ', 'drop the line']),
        'changed/core.yaml': (overlay('', nrf_base.replace('7777', '8888')),
                              ['nrf.sbi.server.0.port (differs)']),
        'wrong-key/core.yaml': (overlay('# base-diff: amf.yaml amf.x\n', nrf_base),
                                ['amf.yaml, which the file does not patch']),
        'malformed/core.yaml': (overlay('# base-diff: nrf.yaml\n', nrf_base),
                                ['malformed directive']),
        'not-a-cm/patch.yaml': ('# base-diff: nrf.yaml nrf.x\nkind: Deployment\n',
                                ['patches no nextgcore-configs']),
        'other-cm/core.yaml': ('kind: ConfigMap\nmetadata: {name: nextgsim-configs}\n'
                               'data: {gnb.yaml: "x: 1"}\n', []),
    }
    failed = 0
    with tempfile.TemporaryDirectory() as d:
        os.makedirs(os.path.join(d, 'k8s/manifests'))
        with open(os.path.join(d, BASE), 'w') as f:
            f.write(base_cm)
        base = configmap_data(os.path.join(d, BASE))
        for rel, (text, want) in cases.items():
            p = os.path.join(d, OVERLAYS, rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, 'w') as f:
                f.write(text)
            got = check_file(p, base, rel)
            ok = (not got) if not want else (
                got and all(any(w in g for g in got) for w in want))
            if not ok:
                failed += 1
                print(f'self-test FAILED for {rel}: want {want or "clean"}, got {got}')
        problems, checked = check(d)
        if checked != 10 or not problems:
            failed += 1
            print(f'self-test FAILED: the tree walk checked {checked} files, {len(problems)} problems')
    if failed:
        return 1
    print(f'self-test ok: {len(cases)} planted overlays, each caught or passed as it should')
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    ap.add_argument('--root', default=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    ap.add_argument('--self-test', action='store_true')
    a = ap.parse_args()
    if a.self_test:
        return self_test()
    result = check(a.root)
    if isinstance(result, list):  # no base
        problems, checked = result, 0
    else:
        problems, checked = result
    for p in problems:
        print(p)
    if problems:
        print(f'{len(problems)} problem(s): an overlay copy of a {BASE} file must equal the '
              f'base but for the paths its "# base-diff:" lines declare (#2453)')
        return 1
    print(f'ok: {checked} overlay file(s) patching {CONFIGMAP}, every copy keeps {BASE}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
