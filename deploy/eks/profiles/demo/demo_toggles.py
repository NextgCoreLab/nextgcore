#!/usr/bin/env python3
"""Merge a demo overlay's toggles into the NF configs of a rendered manifest
stream (PROFILE=demo post-render; nextgcore#1395, nextgsim#458).

A demo overlay deploy/eks/overlays/demo-<key>/ declares a ConfigMap:

    apiVersion: v1
    kind: ConfigMap
    metadata:
      name: nextg-demo-toggles
    data:
      key: <key>                  # the demo key, [a-z0-9-]+; must equal DEMO_KEY
      targets: amf.yaml gnb.yaml  # config files (ConfigMap data keys) that get the block

Every target file gets the convention's block, with the run's mode (shown as
the YAML lines it adds at the config root):

    > demo:
    >   enabled: true
    >   <key>:
    >     enabled: true
    >     mode: <DEMO_MODE>

A demo built on another one (nextgsim#476's d443f-compute-upf runs D443A's EES
ranking, EAS and EEC client in D443A's `static` mode) names it in an optional
`requires` entry, one line per required demo:

    requires: |
      d443a-edge-budget=static ees.yaml eas.yaml ue.yaml

Each listed target also gets `<required key>: {enabled: true, mode: <mode>}`
under the same `demo:` (a target may be in `requires` only, as ue.yaml is). The
required mode is fixed by the overlay; the run's mode is the demo's own.

A target may pin the demo's own mode, as `<file>=<mode>` in `targets`, when its
NF registers other modes than the rest (nextgsim#451's d442s-sense-to-connect:
senfd runs `hints` or `no-hints`, the gNBs always `act`):

    targets: senf.yaml gnb.yaml=act gnb-east.yaml=act

A pinned target gets the overlay's key in its pinned mode, every other target
the run's. The pin never outlives DEMO_MODE=off, which still renders no block
anywhere. A pin must be [a-z0-9-]+ and not `off` (drop the target instead), and
a target may be named once.

The mode is a run parameter, not part of the overlay, so one overlay serves every
mode (k8s/demo-check.sh <key> <mode>). The toggles ConfigMap itself is removed
from the render: it is input to this step, not something the cluster needs.

DEMO_MODE=off (k8s/demo-check.sh <key> off) is the demo's own demo-off arm: the
overlay's topology and images, but no target gets a block, so the run is the
base core on that topology (no required demo either). The render must then hold
no `demo:` key anywhere,
as for the demo-off base overlay. No demo can register a mode named
`off`: nextgcore-demo's and nextgsim-demo's DemoRegistry refuse it.

Fail-closed rules:
  * The demo-off base overlay ("demo") must have no toggles ConfigMap, and the
    render must then contain no `demo:` key in any config. That is the demo-off
    arm's guarantee that it is the 6G profile unchanged. The same holds for a
    verify-<component> overlay, which checks the base core and is no demo.
  * A demo-<key> overlay must have exactly one toggles ConfigMap whose key equals
    DEMO_KEY, a DEMO_MODE, and targets that each exist in exactly one
    ConfigMap. A config that already has a `demo:` block is refused, because a
    second source of truth would make the run ambiguous.

Whether the key and mode are valid is decided by the NF itself at startup
(nextgcore-demo / nextgsim-demo): an unknown one fails the pod, and
demo-check.sh reports it. This step does not keep a second registry.

Usage: demo_toggles.py RENDERED OVERLAY DEMO_KEY DEMO_MODE   (in place)
       demo_toggles.py --self-test
"""
import re
import sys

import yaml

TOGGLES = 'nextg-demo-toggles'
NAME = re.compile(r'^[a-z0-9][a-z0-9-]*$')


def fail(msg):
    sys.exit(f'PROFILE=demo: {msg}')


def has_demo_block(text):
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError:
        return False
    return isinstance(doc, dict) and 'demo' in doc


def assert_no_demo_block(configmaps, what):
    for cm in configmaps:
        for f, text in (cm.get('data') or {}).items():
            if has_demo_block(text):
                fail(f'{what} render has a demo: block in {cm["metadata"]["name"]}/{f}')


def apply(docs, overlay, key, mode):
    """Return the transformed document list, or exit with a named error."""
    toggles = [d for d in docs if d.get('kind') == 'ConfigMap'
               and d.get('metadata', {}).get('name') == TOGGLES]
    configmaps = [d for d in docs if d.get('kind') == 'ConfigMap'
                  and d.get('metadata', {}).get('name') != TOGGLES]

    if overlay == 'demo' or overlay.startswith('verify-'):
        what = 'demo-off' if overlay == 'demo' else overlay
        if toggles:
            fail(f'the {what} overlay must not carry a {TOGGLES} ConfigMap')
        if key or mode:
            fail('DEMO_KEY/DEMO_MODE are set but DEMO_OVERLAY is '
                 + ('the demo-off base' if overlay == 'demo' else f'{overlay}, not a demo'))
        assert_no_demo_block(configmaps, what)
        return docs

    if len(toggles) != 1:
        fail(f'overlay {overlay} must carry exactly one {TOGGLES} ConfigMap, '
             f'found {len(toggles)}')
    data = toggles[0].get('data') or {}
    tkey = str(data.get('key', ''))
    targets = str(data.get('targets', '')).split()
    if overlay != f'demo-{tkey}':
        fail(f'overlay {overlay} declares key {tkey!r}; the overlay must be demo-<key>')
    if not NAME.match(tkey):
        fail(f'demo key {tkey!r} is not [a-z0-9-]+')
    if key != tkey:
        fail(f'DEMO_KEY={key!r} does not match the overlay key {tkey!r}')
    if not mode or not NAME.match(mode):
        fail(f'DEMO_MODE={mode!r} must be set and [a-z0-9-]+')
    if not targets:
        fail(f'{TOGGLES} names no targets')
    extra = set(data) - {'key', 'targets', 'requires'}
    if extra:
        fail(f'{TOGGLES} has unknown data keys {sorted(extra)} '
             f'(expected key, targets, requires)')
    # target -> {demo key: mode}, the run's demo first, in its pinned mode if
    # the target pins one.
    blocks = {}
    for entry in targets:
        target, sep, pin = entry.partition('=')
        if not target:
            fail(f'{TOGGLES} target {entry!r} names no file')
        if sep and not NAME.match(pin):
            fail(f'{TOGGLES} target {entry!r} pins no mode (<file>=<mode>, [a-z0-9-]+)')
        if pin == 'off':
            fail(f'{TOGGLES} target {target} is pinned to mode off: drop it from targets instead')
        if target in blocks:
            fail(f'{TOGGLES} names target {target} twice')
        blocks[target] = {tkey: pin if sep else mode}
    for line in str(data.get('requires', '')).splitlines():
        words = line.split()
        if not words:
            continue
        rkey, sep, rmode = words[0].partition('=')
        if not sep or not NAME.match(rkey) or not NAME.match(rmode):
            fail(f'{TOGGLES} requires line {line.strip()!r} is not '
                 f'<key>=<mode> <target>...')
        if rkey == tkey:
            fail(f'{TOGGLES} requires the overlay\'s own key {tkey!r}')
        if rmode == 'off':
            fail(f'{TOGGLES} requires {rkey} in mode off: drop the line instead')
        if len(words) < 2:
            fail(f'{TOGGLES} requires {rkey} for no target')
        for t in words[1:]:
            if rkey in blocks.setdefault(t, {}):
                fail(f'{TOGGLES} requires {rkey} twice for {t}')
            blocks[t][rkey] = rmode

    if mode == 'off':
        for target in blocks:
            if sum(target in (cm.get('data') or {}) for cm in configmaps) != 1:
                fail(f'target {target} is not in exactly 1 ConfigMap')
        assert_no_demo_block(configmaps, f'{overlay} DEMO_MODE=off')
        return [d for d in docs if d not in toggles]

    for target, demos in blocks.items():
        block = {'enabled': True}
        for k, m in demos.items():
            block[k] = {'enabled': True, 'mode': m}
        owners = [cm for cm in configmaps if target in (cm.get('data') or {})]
        if len(owners) != 1:
            fail(f'target {target} is in {len(owners)} ConfigMaps, expected exactly 1')
        cm = owners[0]
        doc = yaml.safe_load(cm['data'][target])
        if not isinstance(doc, dict):
            fail(f'{cm["metadata"]["name"]}/{target} is not a YAML mapping')
        if 'demo' in doc:
            fail(f'{cm["metadata"]["name"]}/{target} already has a demo: block')
        doc['demo'] = block
        cm['data'][target] = yaml.safe_dump(doc, default_flow_style=False, sort_keys=False)
    return [d for d in docs if d not in toggles]


def self_test():
    base = [
        {'kind': 'ConfigMap', 'metadata': {'name': 'nextgcore-configs'},
         'data': {'amf.yaml': 'amf:\n  sbi: {}\n', 'smf.yaml': 'smf: {}\n'}},
        {'kind': 'ConfigMap', 'metadata': {'name': 'nextgsim-configs'},
         'data': {'gnb.yaml': 'mcc: "999"\n'}},
    ]

    def fresh(*extra):
        return yaml.safe_load(yaml.safe_dump(base)) + [dict(e) for e in extra]

    tog = {'kind': 'ConfigMap', 'metadata': {'name': TOGGLES},
           'data': {'key': 'd1-x', 'targets': 'amf.yaml gnb.yaml'}}

    # demo-off: unchanged.
    docs = fresh()
    assert apply(docs, 'demo', '', '') == fresh()
    # demo-on: both targets get the block, smf does not, toggles removed.
    out = apply(fresh(tog), 'demo-d1-x', 'd1-x', 'closed-loop')
    want = {'enabled': True, 'd1-x': {'enabled': True, 'mode': 'closed-loop'}}
    assert not any(d['metadata']['name'] == TOGGLES for d in out)
    cfg = {d['metadata']['name']: d['data'] for d in out}
    assert yaml.safe_load(cfg['nextgcore-configs']['amf.yaml'])['demo'] == want
    assert yaml.safe_load(cfg['nextgsim-configs']['gnb.yaml'])['demo'] == want
    assert 'demo' not in yaml.safe_load(cfg['nextgcore-configs']['smf.yaml'])
    assert yaml.safe_load(cfg['nextgcore-configs']['amf.yaml'])['amf'] == {'sbi': {}}

    def refused(docs, overlay, key, mode, why):
        try:
            apply(docs, overlay, key, mode)
        except SystemExit as e:
            assert why in str(e), f'{why!r} not in {e}'
            return
        raise AssertionError(f'not refused: {why}')

    # DEMO_MODE=off on a demo overlay: no block anywhere, toggles removed.
    out = apply(fresh(tog), 'demo-d1-x', 'd1-x', 'off')
    assert not any(d['metadata']['name'] == TOGGLES for d in out)
    assert out == fresh(), 'DEMO_MODE=off must leave every config as the overlay has it'

    planted = fresh()
    planted[0]['data']['amf.yaml'] = 'amf: {}\ndemo:\n  enabled: false\n'
    refused(planted, 'demo', '', '', 'demo-off render has a demo: block')
    refused(fresh(tog), 'demo', '', '', 'must not carry')
    refused(fresh(), 'demo', 'd1-x', 'a', 'demo-off base')
    # verify-<component>: the same rules as the demo-off base.
    assert apply(fresh(), 'verify-n1', '', '') == fresh()
    refused(planted, 'verify-n1', '', '', 'verify-n1 render has a demo: block')
    refused(fresh(tog), 'verify-n1', '', '', 'the verify-n1 overlay must not carry')
    refused(fresh(), 'verify-n1', 'd1-x', '', 'not a demo')
    refused(fresh(), 'verify-n1', '', 'off', 'not a demo')
    refused(fresh(), 'demo-d1-x', 'd1-x', 'a', 'exactly one')
    refused(fresh(tog), 'demo-d1-x', 'd1-y', 'a', 'does not match')
    refused(fresh(tog), 'demo-d1-x', 'd1-x', '', 'DEMO_MODE')
    refused(fresh(tog), 'demo-d1-x', 'd1-x', 'Bad Mode', 'DEMO_MODE')
    refused(fresh(tog), 'demo-other', 'd1-x', 'a', 'must be demo-<key>')
    bad_target = dict(tog, data={'key': 'd1-x', 'targets': 'nope.yaml'})
    refused(fresh(bad_target), 'demo-d1-x', 'd1-x', 'a', 'in 0 ConfigMaps')
    extra = dict(tog, data={'key': 'd1-x', 'targets': 'amf.yaml', 'mode': 'a'})
    refused(fresh(extra), 'demo-d1-x', 'd1-x', 'a', 'unknown data keys')
    refused(planted + [tog], 'demo-d1-x', 'd1-x', 'a', 'already has a demo: block')
    refused(planted + [tog], 'demo-d1-x', 'd1-x', 'off', 'DEMO_MODE=off render has a demo: block')
    refused(fresh(bad_target), 'demo-d1-x', 'd1-x', 'off', 'not in exactly 1 ConfigMap')
    refused(fresh(tog), 'demo-d1-x', 'd1-y', 'off', 'does not match')

    # requires (nextgsim#476): fixed blocks of another demo, on its own targets
    # too (smf.yaml gets only the required one), never in DEMO_MODE=off.
    req = dict(tog, data={'key': 'd1-x', 'targets': 'amf.yaml gnb.yaml',
                          'requires': 'd0-base=static amf.yaml smf.yaml\n'})
    out = apply(fresh(req), 'demo-d1-x', 'd1-x', 'closed-loop')
    cfg = {d['metadata']['name']: d['data'] for d in out}
    assert yaml.safe_load(cfg['nextgcore-configs']['amf.yaml'])['demo'] == {
        'enabled': True, 'd1-x': {'enabled': True, 'mode': 'closed-loop'},
        'd0-base': {'enabled': True, 'mode': 'static'}}
    assert yaml.safe_load(cfg['nextgcore-configs']['smf.yaml'])['demo'] == {
        'enabled': True, 'd0-base': {'enabled': True, 'mode': 'static'}}
    assert yaml.safe_load(cfg['nextgsim-configs']['gnb.yaml'])['demo'] == want
    assert apply(fresh(req), 'demo-d1-x', 'd1-x', 'off') == fresh(), \
        'DEMO_MODE=off must not add a required demo either'

    def req_tog(line):
        return dict(tog, data={'key': 'd1-x', 'targets': 'amf.yaml', 'requires': line})
    refused(fresh(req_tog('d0-base amf.yaml')), 'demo-d1-x', 'd1-x', 'a', 'is not <key>=<mode>')
    refused(fresh(req_tog('d0-base=Static amf.yaml')), 'demo-d1-x', 'd1-x', 'a', 'is not <key>=<mode>')
    refused(fresh(req_tog('d1-x=static smf.yaml')), 'demo-d1-x', 'd1-x', 'a', "overlay's own key")
    refused(fresh(req_tog('d0-base=off smf.yaml')), 'demo-d1-x', 'd1-x', 'a', 'in mode off')
    refused(fresh(req_tog('d0-base=static')), 'demo-d1-x', 'd1-x', 'a', 'for no target')
    refused(fresh(req_tog('d0-base=static smf.yaml\nd0-base=dyn smf.yaml')),
            'demo-d1-x', 'd1-x', 'a', 'twice for smf.yaml')
    refused(fresh(req_tog('d0-base=static nope.yaml')), 'demo-d1-x', 'd1-x', 'a', 'in 0 ConfigMaps')
    refused(fresh(req_tog('d0-base=static nope.yaml')), 'demo-d1-x', 'd1-x', 'off',
            'not in exactly 1 ConfigMap')

    # A pinned target (nextgsim#451): the overlay's key in the pinned mode
    # there, the run's mode on the others, the required demo beside both;
    # DEMO_MODE=off still renders nothing, pin or not.
    pin = dict(tog, data={'key': 'd1-x', 'targets': 'amf.yaml gnb.yaml=act',
                          'requires': 'd0-base=static amf.yaml gnb.yaml\n'})
    out = apply(fresh(pin), 'demo-d1-x', 'd1-x', 'hints')
    cfg = {d['metadata']['name']: d['data'] for d in out}
    assert yaml.safe_load(cfg['nextgcore-configs']['amf.yaml'])['demo'] == {
        'enabled': True, 'd1-x': {'enabled': True, 'mode': 'hints'},
        'd0-base': {'enabled': True, 'mode': 'static'}}
    assert yaml.safe_load(cfg['nextgsim-configs']['gnb.yaml'])['demo'] == {
        'enabled': True, 'd1-x': {'enabled': True, 'mode': 'act'},
        'd0-base': {'enabled': True, 'mode': 'static'}}
    assert 'demo' not in yaml.safe_load(cfg['nextgcore-configs']['smf.yaml'])
    assert not any(d['metadata']['name'] == TOGGLES for d in out)
    out = apply(fresh(pin), 'demo-d1-x', 'd1-x', 'act')
    cfg = {d['metadata']['name']: d['data'] for d in out}
    assert yaml.safe_load(cfg['nextgcore-configs']['amf.yaml'])['demo']['d1-x']['mode'] == 'act'
    assert apply(fresh(pin), 'demo-d1-x', 'd1-x', 'off') == fresh(), \
        'DEMO_MODE=off must clear a pinned target too'

    def pin_tog(targets):
        return dict(tog, data={'key': 'd1-x', 'targets': targets})
    for mode in ('a', 'off'):
        refused(fresh(pin_tog('amf.yaml gnb.yaml=Act')), 'demo-d1-x', 'd1-x', mode, 'pins no mode')
        refused(fresh(pin_tog('amf.yaml gnb.yaml=')), 'demo-d1-x', 'd1-x', mode, 'pins no mode')
        refused(fresh(pin_tog('amf.yaml gnb.yaml=a=b')), 'demo-d1-x', 'd1-x', mode, 'pins no mode')
        refused(fresh(pin_tog('amf.yaml =act')), 'demo-d1-x', 'd1-x', mode, 'names no file')
        refused(fresh(pin_tog('amf.yaml gnb.yaml=off')), 'demo-d1-x', 'd1-x', mode, 'pinned to mode off')
        refused(fresh(pin_tog('gnb.yaml gnb.yaml=act')), 'demo-d1-x', 'd1-x', mode, 'target gnb.yaml twice')
        refused(fresh(pin_tog('amf.yaml amf.yaml')), 'demo-d1-x', 'd1-x', mode, 'target amf.yaml twice')
    refused(fresh(pin_tog('amf.yaml nope.yaml=act')), 'demo-d1-x', 'd1-x', 'a', 'in 0 ConfigMaps')
    refused(fresh(pin_tog('amf.yaml nope.yaml=act')), 'demo-d1-x', 'd1-x', 'off',
            'not in exactly 1 ConfigMap')
    refused(fresh(dict(tog, data={'key': 'd1-x', 'targets': 'amf.yaml gnb.yaml=act',
                                  'requires': 'd1-x=act gnb.yaml\n'})),
            'demo-d1-x', 'd1-x', 'a', "overlay's own key")
    print('demo_toggles self-test ok')
    return 0


def main(argv):
    if argv[1:] == ['--self-test']:
        return self_test()
    if len(argv) != 5:
        sys.exit(__doc__)
    path, overlay, key, mode = argv[1:]
    docs = [d for d in yaml.safe_load_all(open(path)) if d]
    out = apply(docs, overlay, key, mode)
    with open(path, 'w') as f:
        yaml.safe_dump_all(out, f, default_flow_style=False)
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
