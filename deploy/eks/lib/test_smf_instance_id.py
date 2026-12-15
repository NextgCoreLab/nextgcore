"""Fixture tests of lib/smf_instance_id.py and the profiles' SMF IDs (nextgcore#2331).

Run: cd deploy/eks/lib && python3 -m unittest -v test_smf_instance_id
"""

import os
import subprocess
import unittest

import yaml

import smf_instance_id as sii

HERE = os.path.dirname(os.path.abspath(__file__))
TABLE = os.path.join(HERE, '..', '..', '..', 'docker', 'rust', 'certs', 'nf-identities.txt')
OWN = '6b1d7e3c-2331-4000-8000-0000000005f0'


def table_text():
    with open(TABLE) as f:
        return f.read()


def table_ids(text):
    return {f[0]: f[2] for f in (l.split() for l in text.splitlines())
            if len(f) >= 3 and not f[0].startswith('#')}


def taken(name, row):
    """nextg_smf_ids_taken <name> <row> (lib/profile.sh) as (who, id) pairs."""
    out = subprocess.run(
        ['bash', '-c', 'source "$1/profile.sh" && nextg_smf_ids_taken "$2" "$3"',
         '_', HERE, name, row], capture_output=True, text=True, check=True).stdout
    return [tuple(l.rsplit('=', 1)) for l in out.splitlines()]


def deployment(name, env, containers=None):
    return {'apiVersion': 'apps/v1', 'kind': 'Deployment', 'metadata': {'name': name},
            'spec': {'template': {'spec': {'containers': containers or [
                {'name': name, 'image': 'smf', 'env': env}]}}}}


def profile(name):
    """(namespace, PROFILE_SMF_INSTANCE_ID) of profile `name`, as deploy-eks.sh loads it."""
    out = subprocess.run(
        ['bash', '-c', 'source "$1/profile.sh" && nextg_load_profile "$2" >/dev/null '
         '&& printf "%s %s" "${PROFILE_NAMESPACE}" "${PROFILE_SMF_INSTANCE_ID}"',
         '_', HERE, name], capture_output=True, text=True, check=True).stdout.split()
    return out[0], (out[1] if len(out) > 1 else '')


class Table(unittest.TestCase):
    def test_only_the_smf_row_takes_the_id(self):
        text = table_text()
        before, after = table_ids(text), table_ids(sii.table(text, OWN))
        self.assertEqual(after['smf'], OWN)
        self.assertNotEqual(before['smf'], OWN)
        self.assertEqual({k: v for k, v in after.items() if k != 'smf'},
                         {k: v for k, v in before.items() if k != 'smf'})
        self.assertEqual(len(sii.table(text, OWN).splitlines()), len(text.splitlines()))

    def test_refused_ids(self):
        text = table_text()
        for bad, why in ((OWN.upper(), 'lower-case UUID version 4'),
                         ('smf-1', 'lower-case UUID version 4'),
                         ('6b1d7e3c-2331-1000-8000-0000000005f0', 'lower-case UUID version 4'),
                         (table_ids(text)['amf'], "row amf's nfInstanceId")):
            with self.assertRaises(sii.Refused) as e:
                sii.table(text, bad)
            self.assertIn(why, str(e.exception), bad)
        with self.assertRaises(sii.Refused) as e:
            sii.table('amf AMF %s -\n' % OWN.replace('2331', '2332'), OWN)
        self.assertIn('no smf row', str(e.exception))

    def test_an_id_another_namespace_runs_under_is_refused(self):
        """#2412 m2: an ID in `taken` is refused, naming whose it is; others pass."""
        text = table_text()
        other = OWN.replace('2331', '2332')
        with self.assertRaises(sii.Refused) as e:
            sii.table(text, OWN, [('PROFILE=x (namespace nextg-x)', other),
                                  ('PROFILE=y (namespace nextg-y)', OWN.upper())])
        self.assertIn('is the SMF instance ID of PROFILE=y (namespace nextg-y)', str(e.exception))
        self.assertEqual(table_ids(sii.table(text, OWN, [('PROFILE=x', other)]))['smf'], OWN)

    def test_row_id(self):
        self.assertEqual(sii.row_id(table_text()), table_ids(table_text())['smf'])
        with self.assertRaises(sii.Refused):
            sii.row_id('amf AMF %s -\n' % OWN)


class Manifest(unittest.TestCase):
    def test_the_smf_container_pins_the_id(self):
        pinned = [{'name': 'RUST_LOG', 'value': 'info'},
                  {'name': sii.VAR, 'value': '6b1d7e3c-0000-4000-8000-0000000005f0'}]
        amf = deployment('amf', [{'name': 'NEXTGCORE_AMF_INSTANCE_ID', 'value': 'a'}])
        docs = sii.manifest([amf, deployment('smf', pinned)], OWN)
        env = docs[1]['spec']['template']['spec']['containers'][0]['env']
        self.assertEqual(env, [{'name': 'RUST_LOG', 'value': 'info'},
                               {'name': sii.VAR, 'value': OWN}])
        self.assertEqual(docs[0], deployment('amf', [{'name': 'NEXTGCORE_AMF_INSTANCE_ID',
                                                      'value': 'a'}]))
        # An unpinned SMF gets the variable; a valueFrom gives way to the value.
        env = sii.manifest([deployment('smf', [])], OWN)[0]['spec']['template']['spec'][
            'containers'][0]['env']
        self.assertEqual(env, [{'name': sii.VAR, 'value': OWN}])
        env = sii.manifest([deployment('smf', [{'name': sii.VAR, 'valueFrom': {}}])], OWN)[0][
            'spec']['template']['spec']['containers'][0]['env']
        self.assertEqual(env, [{'name': sii.VAR, 'value': OWN}])

    def test_refused_renders(self):
        for docs, why in (([], '0 smf Deployments'),
                          ([deployment('smf', []), deployment('smf', [])], '2 smf Deployments'),
                          ([deployment('smf', [], [{'name': 'x'}])], 'no container smf'),
                          ([deployment('smf', [{'name': sii.VAR, 'value': 'a'},
                                               {'name': sii.VAR, 'value': 'b'}])], '2 times')):
            with self.assertRaises(sii.Refused) as e:
                sii.manifest(docs, OWN)
            self.assertIn(why, str(e.exception))
        with self.assertRaises(sii.Refused):
            sii.manifest([deployment('smf', [])], 'smf-1')

    def test_the_command_line(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, 'r.yaml')
            with open(path, 'w') as f:
                yaml.safe_dump_all([deployment('smf', [])], f)
            out = subprocess.run(['python3', os.path.join(HERE, 'smf_instance_id.py'),
                                  'manifest', path, OWN], capture_output=True, text=True,
                                 check=True).stdout
            env = list(yaml.safe_load_all(out))[0]['spec']['template']['spec'][
                'containers'][0]['env']
            self.assertEqual(env, [{'name': sii.VAR, 'value': OWN}])
            r = subprocess.run(['python3', os.path.join(HERE, 'smf_instance_id.py'),
                                'table', TABLE, 'smf-1'], capture_output=True, text=True)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn('smf-1 is not a lower-case UUID version 4', r.stderr)
            # #2412 m2: WHO=ID arguments, WHO itself holding an =.
            cli = ['python3', os.path.join(HERE, 'smf_instance_id.py')]
            r = subprocess.run(cli + ['table', TABLE, OWN, 'PROFILE=6g (namespace nextg-6g)=' + OWN],
                               capture_output=True, text=True)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn('is the SMF instance ID of PROFILE=6g (namespace nextg-6g)', r.stderr)
            r = subprocess.run(cli + ['row', TABLE], capture_output=True, text=True, check=True)
            self.assertEqual(r.stdout.strip(), table_ids(table_text())['smf'])


class Profiles(unittest.TestCase):
    """Every namespace of a cluster shares the pod network, so the profiles that
    deploy the base SMF each run it under an ID of their own."""

    def test_each_namespace_has_its_own_smf_id(self):
        base = table_ids(table_text())['smf']
        seen = {}
        for name in ('5g', '6g', 'demo'):
            ns, own = profile(name)
            nf_id = own or base
            if own:
                self.assertRegex(own, sii.UUID4, name)
                self.assertNotIn(own, table_ids(table_text()).values(), name)
            self.assertNotIn(nf_id, seen, '%s and %s share %s' % (seen.get(nf_id), ns, nf_id))
            seen[nf_id] = ns
        self.assertEqual(profile('5g'), ('nextg-system', ''))
        # PROFILE=epc runs its own smfd as the PGW-C, with no NRF and no AMF, and pins
        # no ID: it is generated at each start, so it is never another SMF's.
        self.assertEqual(profile('epc'), ('nextg-epc', ''))

    def test_no_profile_takes_another_namespaces_smf_id(self):
        """#2412 m2: SMF_INSTANCE_ID on one profile, set to the ID another
        profile's namespace runs its SMF under, is refused; its own is not."""
        text = table_text()
        base = sii.row_id(text)
        own = {name: profile(name)[1] or base for name in ('5g', '6g', 'demo')}
        for name in own:
            pairs = taken(name, base)
            for other, nf_id in own.items():
                if other == name:
                    self.assertEqual(table_ids(sii.table(text, nf_id, pairs))['smf'], nf_id, name)
                    continue
                with self.assertRaises(sii.Refused, msg='%s accepted %s\'s %s' % (name, other, nf_id)):
                    sii.table(text, nf_id, pairs)
        # 5g pins none: the smf row's ID is its own, the others' are taken.
        self.assertNotIn(base, [i for _, i in taken('5g', base)])
        self.assertIn(('PROFILE=6g (namespace nextg-6g)', own['6g']), taken('5g', base))


if __name__ == '__main__':
    unittest.main()
