#!/usr/bin/env python3
"""Swap the control-plane-only UPF Deployments of a render for the privileged
data-plane variant (deploy-eks.sh ENABLE_DATAPLANE=true).

Usage: upf_dataplane_swap.py [--no-node-selector] PATCH RENDERED "NAME [NAME...]"  > swapped.yaml
       upf_dataplane_swap.py --self-test

PATCH is the profile's PROFILE_DATAPLANE_PATCH (profiles/5g/patches/
upf-dataplane.yaml); NAME the profile's PROFILE_DATAPLANE_DEPLOYMENT, a
space-separated list (demo d443f-compute-upf has two UPFs, nextgsim#476).
The variant's nodeSelector (nextg.io/dataplane=true) pins the UPF to a
labelled node; --no-node-selector leaves it out, for a platform whose tenant
cannot label nodes (deploy-eks.sh's platform_dataplane_placement, #2561).
For each named Deployment, containers[0] takes the variant's command,
securityContext and readinessProbe; its args are dropped, because wrapper.sh
execs a fixed command line; the variant's volumes and mounts win by name and
path, and the others stay, for another container of the pod (a demo sidecar's
nf-tls Secrets, #1617; d443f's read-only EAS load file).

Refused, exit 1 with the reason:
  * a name with no Deployment in the render;
  * a Deployment whose containers[0] is not the UPF (a sidecar merged ahead);
  * args beyond the base no-data-plane ones (profiles/5g/patches/
    upf-nodataplane.yaml): wrapper.sh cannot pass them, so swapping would drop
    an overlay's flag without a word (nextgcore#2459). A setting that must
    survive the swap goes in the environment (UPF_MAX_SESSIONS, #2456).
"""
import copy
import sys

import yaml

# The args of profiles/5g/patches/upf-nodataplane.yaml, the only ones the swap
# may drop. The self-test holds this to that file.
BASE_ARGS = ['-c', '/etc/nextgcore/upf.yaml', '--pfcp-addr', '0.0.0.0',
             '--gtpu-addr', '0.0.0.0', '--no-dataplane']


class SwapError(Exception):
    pass


def swap(patch, docs, names, node_selector=True):
    """The documents `docs` with each Deployment of `names` swapped for the
    variant in `patch` (a Deployment), pinned by its nodeSelector unless
    `node_selector` is false. Empty documents are dropped. Raises SwapError."""
    if not names:
        raise SwapError('no Deployment named to swap')
    ps = patch['spec']['template']['spec']
    pc = ps['containers'][0]
    out = []
    swapped = set()
    for d in docs:
        if not d:
            continue
        if d.get('kind') == 'Deployment' and d['metadata']['name'] in names:
            name = d['metadata']['name']
            swapped.add(name)
            spec = d['spec']['template']['spec']
            if node_selector:
                spec['nodeSelector'] = ps['nodeSelector']
            own = {v['name'] for v in ps['volumes']}
            spec['volumes'] = ps['volumes'] + [v for v in spec.get('volumes', [])
                                               if v['name'] not in own]
            c = spec['containers'][0]
            # By index, so a patch that reordered the containers (a demo
            # sidecar merged ahead of the UPF) fails here, not swap the sidecar.
            if c.get('name') != pc['name']:
                raise SwapError('%s: containers[0] is %r, not %r'
                                % (name, c.get('name'), pc['name']))
            extra = [a for a in c.get('args', []) if a not in BASE_ARGS]
            if extra:
                raise SwapError('%s: wrapper.sh takes no flags, and the swap would drop %s '
                                '(set it in the environment instead)' % (name, ' '.join(extra)))
            c['command'] = pc['command']
            c.pop('args', None)
            c['securityContext'] = pc['securityContext']
            mine = {m['mountPath'] for m in pc['volumeMounts']}
            c['volumeMounts'] = pc['volumeMounts'] + [m for m in c.get('volumeMounts', [])
                                                      if m['mountPath'] not in mine]
            c['readinessProbe'] = pc['readinessProbe']
            c.pop('livenessProbe', None)
        out.append(d)
    missing = [n for n in names if n not in swapped]
    if missing:
        raise SwapError('no Deployment %s in the render to swap' % ' '.join(missing))
    return out


def dump(docs):
    return yaml.safe_dump_all(docs, default_flow_style=False)


def main(argv):
    if argv[1:] == ['--self-test']:
        return self_test()
    args = argv[1:]
    node_selector = True
    if args[:1] == ['--no-node-selector']:
        node_selector = False
        args = args[1:]
    if len(args) != 3:
        sys.stderr.write(__doc__)
        return 2
    with open(args[0]) as f:
        patch = yaml.safe_load(f)
    with open(args[1]) as f:
        docs = list(yaml.safe_load_all(f))
    try:
        out = swap(patch, docs, args[2].split(), node_selector)
    except SwapError as e:
        print('upf_dataplane_swap: %s' % e, file=sys.stderr)
        return 1
    sys.stdout.write(dump(out))
    return 0


# --- self-test ---------------------------------------------------------------

def _reference_main_929a6439(patch, docs, names):
    """deploy-eks.sh's swap as it was on main at 929a6439 (#2458), frozen: the
    single-name output must stay byte-identical to it."""
    ps = patch['spec']['template']['spec']
    pc = ps['containers'][0]
    out = []
    swapped = set()
    for d in docs:
        if not d:
            continue
        if d.get('kind') == 'Deployment' and d['metadata']['name'] in names:
            swapped.add(d['metadata']['name'])
            spec = d['spec']['template']['spec']
            spec['nodeSelector'] = ps['nodeSelector']
            own = {v['name'] for v in ps['volumes']}
            spec['volumes'] = ps['volumes'] + [v for v in spec.get('volumes', [])
                                               if v['name'] not in own]
            c = spec['containers'][0]
            if c.get('name') != pc['name']:
                sys.exit('%s: containers[0] is %r, not %r' % (d['metadata']['name'],
                                                             c.get('name'), pc['name']))
            c['command'] = pc['command']
            c.pop('args', None)
            c['securityContext'] = pc['securityContext']
            mine = {m['mountPath'] for m in pc['volumeMounts']}
            c['volumeMounts'] = pc['volumeMounts'] + [m for m in c.get('volumeMounts', [])
                                                      if m['mountPath'] not in mine]
            c['readinessProbe'] = pc['readinessProbe']
            c.pop('livenessProbe', None)
        out.append(d)
    missing = [n for n in names if n not in swapped]
    if missing:
        sys.exit('no Deployment %s in the render to swap' % ' '.join(missing))
    return yaml.safe_dump_all(out, default_flow_style=False)


def self_test():
    import os
    import subprocess
    import unittest

    eks = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    root = os.path.dirname(os.path.dirname(eks))

    def load(rel, many=False):
        with open(os.path.join(root, rel)) as f:
            return list(yaml.safe_load_all(f)) if many else yaml.safe_load(f)

    def strip_patch_markers(x):
        if isinstance(x, dict):
            return {k: strip_patch_markers(v) for k, v in x.items() if k != '$patch'}
        if isinstance(x, list):
            return [strip_patch_markers(v) for v in x
                    if not (isinstance(v, dict) and set(v) == {'$patch'})]
        return x

    nodp = load('deploy/eks/profiles/5g/patches/upf-nodataplane.yaml')
    patch = load('deploy/eks/profiles/5g/patches/upf-dataplane.yaml')

    def render():
        """k8s/manifests/upf.yaml with the 5g profile's no-data-plane patch
        applied (its fields are all $patch: replace), as a profile renders it."""
        docs = load('k8s/manifests/upf.yaml', many=True)
        npc = strip_patch_markers(nodp['spec']['template']['spec'])
        for d in docs:
            if d and d.get('kind') == 'Deployment' and d['metadata']['name'] == 'upf':
                spec = d['spec']['template']['spec']
                c = spec['containers'][0]
                for k, v in npc['containers'][0].items():
                    if k != 'name':
                        c[k] = copy.deepcopy(v)
                spec['volumes'] = copy.deepcopy(npc['volumes'])
        return docs

    def upf(docs, name='upf'):
        return next(d for d in docs if d and d.get('kind') == 'Deployment'
                    and d['metadata']['name'] == name)

    def d443f_render():
        """Two UPFs, each with a she-eas sidecar appended, its nf-tls volume and
        the shared load emptyDir, as demo-d443f-compute-upf renders them."""
        docs = render()
        a = upf(docs)
        spec = a['spec']['template']['spec']
        spec['containers'][0]['volumeMounts'].append(
            {'name': 'd443f-load', 'mountPath': '/run/d443f', 'readOnly': True})
        spec['containers'][0].setdefault('env', []).append(
            {'name': 'UPF_MAX_SESSIONS', 'value': '10'})
        spec['containers'].append({
            'name': 'she-eas', 'image': 'nextgsim-ue:latest',
            'volumeMounts': [{'name': 'nf-tls-eas', 'mountPath': '/etc/nextgcore/certs'},
                             {'name': 'd443f-load', 'mountPath': '/run/d443f'}]})
        spec['volumes'] += [{'name': 'nf-tls-eas', 'secret': {'secretName': 'nf-tls-eas-a'}},
                            {'name': 'd443f-load', 'emptyDir': {'medium': 'Memory'}}]
        b = copy.deepcopy(a)
        b['metadata']['name'] = 'upf-b'
        b['spec']['template']['spec']['volumes'][-2]['secret']['secretName'] = 'nf-tls-eas-b'
        docs.insert(docs.index(a) + 1, b)
        return docs

    def profile_names(profile, **env):
        """PROFILE_DATAPLANE_DEPLOYMENT and _PATCH as deploy-eks.sh loads them."""
        script = ('source "$1/lib/profile.sh" && nextg_load_profile "$2" >/dev/null && '
                  'printf "%s\\n%s" "$PROFILE_DATAPLANE_DEPLOYMENT" "$PROFILE_DATAPLANE_PATCH"')
        r = subprocess.run(['bash', '-c', script, '-', eks, profile], capture_output=True,
                           text=True, env=dict(os.environ, **env), check=True)
        deploy, _, patch_path = r.stdout.partition('\n')
        return deploy.split(), patch_path

    class Swap(unittest.TestCase):

        def test_base_args_are_the_no_data_plane_patch(self):
            self.assertEqual(BASE_ARGS, nodp['spec']['template']['spec']['containers'][0]['args'])

        def test_the_render_fixture_carries_the_base_args(self):
            self.assertEqual(upf(render())['spec']['template']['spec']['containers'][0]['args'],
                             BASE_ARGS)

        def test_single_name_is_byte_identical_to_main(self):
            self.assertEqual(dump(swap(patch, render(), ['upf'])),
                             _reference_main_929a6439(patch, render(), ['upf']))

        def test_each_profile_swaps_as_main_did(self):
            # 5g and 6g (which sources 5g): the single "upf", byte-identical to
            # main. epc names none, so deploy-eks.sh runs no swap at all.
            seen = {}
            for p in sorted(os.listdir(os.path.join(eks, 'profiles'))):
                if p == 'demo':
                    continue
                names, patch_path = profile_names(p)
                seen[p] = names
                if not names:
                    continue
                self.assertEqual(patch_path, 'profiles/5g/patches/upf-dataplane.yaml', p)
                self.assertEqual(dump(swap(patch, render(), names)),
                                 _reference_main_929a6439(patch, render(), names), p)
            self.assertEqual(seen.get('5g'), ['upf'])
            self.assertEqual(seen.get('6g'), ['upf'])
            self.assertEqual(seen.get('epc'), [])

        def test_the_demo_profile_names_the_overlays_upfs(self):
            self.assertEqual(profile_names('demo')[0], ['upf'])
            self.assertEqual(profile_names('demo', DEMO_OVERLAY='demo-d443f-compute-upf')[0],
                             ['upf', 'upf-b'])
            self.assertEqual(profile_names('demo', DEMO_OVERLAY='verify-upf')[0],
                             ['upf', 'verify-upf'])

        def test_two_upfs_both_swap_and_keep_the_sidecar(self):
            out = swap(patch, d443f_render(), ['upf', 'upf-b'])
            self.assertEqual(dump(out), _reference_main_929a6439(
                patch, d443f_render(), ['upf', 'upf-b']))
            pc = patch['spec']['template']['spec']['containers'][0]
            for name, secret in (('upf', 'nf-tls-eas-a'), ('upf-b', 'nf-tls-eas-b')):
                spec = upf(out, name)['spec']['template']['spec']
                c, side = spec['containers']
                self.assertEqual(c['command'], pc['command'], name)
                self.assertNotIn('args', c, name)
                self.assertIn({'name': 'UPF_MAX_SESSIONS', 'value': '10'}, c['env'], name)
                self.assertIn('/run/d443f', [m['mountPath'] for m in c['volumeMounts']], name)
                self.assertEqual(side['name'], 'she-eas', name)
                vols = {v['name']: v for v in spec['volumes']}
                self.assertEqual(vols['nf-tls-eas']['secret']['secretName'], secret, name)
                self.assertIn('d443f-load', vols, name)

        def test_a_name_not_in_the_render_is_refused(self):
            with self.assertRaisesRegex(SwapError, 'no Deployment upf-c in the render'):
                swap(patch, render(), ['upf', 'upf-c'])

        def test_no_name_is_refused(self):
            with self.assertRaisesRegex(SwapError, 'no Deployment named'):
                swap(patch, render(), [])

        def test_a_sidecar_ahead_of_the_upf_is_refused(self):
            docs = d443f_render()
            cs = upf(docs, 'upf-b')['spec']['template']['spec']['containers']
            cs.reverse()
            with self.assertRaisesRegex(SwapError, "upf-b: containers\\[0\\] is 'she-eas'"):
                swap(patch, docs, ['upf', 'upf-b'])

        def test_a_flag_beyond_the_base_args_is_refused(self):
            docs = d443f_render()
            upf(docs, 'upf-b')['spec']['template']['spec']['containers'][0]['args'] += [
                '--max-sessions', '10']
            with self.assertRaisesRegex(
                    SwapError, 'upf-b: wrapper.sh takes no flags, and the swap would drop '
                               '--max-sessions 10'):
                swap(patch, docs, ['upf', 'upf-b'])

        def test_the_cli_exits_1_naming_the_refusal(self):
            import tempfile
            docs = render()
            upf(docs)['spec']['template']['spec']['containers'][0]['args'].append('--x')
            with tempfile.NamedTemporaryFile('w', suffix='.yaml') as f:
                f.write(dump(docs))
                f.flush()
                r = subprocess.run([sys.executable, os.path.abspath(__file__),
                                    os.path.join(eks, 'profiles/5g/patches/upf-dataplane.yaml'),
                                    f.name, 'upf'], capture_output=True, text=True)
            self.assertEqual(r.returncode, 1)
            self.assertEqual(r.stdout, '')
            self.assertIn('would drop --x', r.stderr)

        def test_no_node_selector_drops_only_the_pin(self):
            pinned = swap(patch, render(), ['upf'])
            free = swap(patch, render(), ['upf'], node_selector=False)
            self.assertEqual(upf(pinned)['spec']['template']['spec']['nodeSelector'],
                             patch['spec']['template']['spec']['nodeSelector'])
            self.assertNotIn('nodeSelector', upf(free)['spec']['template']['spec'])
            upf(pinned)['spec']['template']['spec'].pop('nodeSelector')
            self.assertEqual(dump(free), dump(pinned))

        def test_the_cli_takes_no_node_selector_first(self):
            import tempfile
            with tempfile.NamedTemporaryFile('w', suffix='.yaml') as f:
                f.write(dump(render()))
                f.flush()
                cmd = [sys.executable, os.path.abspath(__file__)]
                tail = [os.path.join(eks, 'profiles/5g/patches/upf-dataplane.yaml'), f.name, 'upf']
                free = subprocess.run(cmd + ['--no-node-selector'] + tail,
                                      capture_output=True, text=True)
                pinned = subprocess.run(cmd + tail, capture_output=True, text=True)
                late = subprocess.run(cmd + tail + ['--no-node-selector'],
                                      capture_output=True, text=True)
            self.assertEqual((free.returncode, pinned.returncode), (0, 0))
            self.assertNotIn('nodeSelector', free.stdout)
            self.assertIn('nextg.io/dataplane', pinned.stdout)
            self.assertEqual(late.returncode, 2)

    result = unittest.TextTestRunner(verbosity=2).run(
        unittest.defaultTestLoader.loadTestsFromTestCase(Swap))
    return 0 if result.wasSuccessful() else 1


if __name__ == '__main__':
    sys.exit(main(sys.argv))
