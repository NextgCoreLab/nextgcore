#!/usr/bin/env python3
"""Refuse a rendered config with a duplicate key (#2538).

    config_keys.py <render.yaml>...   check every ConfigMap config in each render
    config_keys.py --self-test

Every ConfigMap value whose key ends in .yaml or .yml is a config an NF or a
simulator loads, and their loaders (serde_yaml) refuse a mapping with a key
twice. PyYAML keeps the last one silently, so a doubled config passes every
check that loads it with yaml.safe_load, and demo_toggles.py's rewrite of a
target in a demo mode drops the doubling from that render. A DEMO_MODE=off
deploy ships the configs as kustomize renders them, so CI checks the raw
render of every kustomization.

Prints one line per bad config and exits 1 when there is one, 0 otherwise,
2 on a usage error.
"""

import sys

import yaml


class _Strict(yaml.SafeLoader):
    pass


def _no_duplicates(loader, node, deep=False):
    seen = set()
    for k, _ in node.value:
        name = loader.construct_object(k, deep=True)
        if name in seen:
            raise ValueError(f"duplicate key {name!r} at line {k.start_mark.line + 1}")
        seen.add(name)
    return yaml.SafeLoader.construct_mapping(loader, node, deep)


_Strict.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _no_duplicates)


def duplicates(docs):
    """[(configmap/key, why)] for each ConfigMap config with a key twice."""
    bad = []
    for d in docs:
        if not isinstance(d, dict) or d.get("kind") != "ConfigMap":
            continue
        for k, v in (d.get("data") or {}).items():
            if not k.endswith((".yaml", ".yml")) or not isinstance(v, str):
                continue
            try:
                yaml.load(v, Loader=_Strict)
            except ValueError as e:
                bad.append((f'{d["metadata"]["name"]}/{k}', str(e)))
    return bad


def _cm(**data):
    return {"kind": "ConfigMap", "metadata": {"name": "cm"}, "data": data}


def self_test():
    cases = [
        ("one config, keys once", [_cm(**{"gnb.yaml": "nci: 16\ntac: 1\n"})], 0),
        ("a top-level key twice", [_cm(**{"gnb.yaml": "nci: 16\ntac: 1\nnci: 16\n"})], 1),
        ("a nested key twice", [_cm(**{"gnb.yaml": "sen2:\n  a: 1\n  a: 2\n"})], 1),
        ("a .yml config", [_cm(**{"ue.yml": "x: 1\nx: 1\n"})], 1),
        ("not a config (.json)", [_cm(**{"a.json": "x: 1\nx: 1\n"})], 0),
        ("the same key in two configs", [_cm(**{"a.yaml": "x: 1\n", "b.yaml": "x: 1\n"})], 0),
        ("a Secret is not checked", [{"kind": "Secret", "data": {"a.yaml": "x: 1\nx: 1\n"}}], 0),
    ]
    failed = 0
    for label, docs, want in cases:
        got = len(duplicates(docs))
        ok = got == want
        failed += not ok
        print(f"{'ok  ' if ok else 'FAIL'} {label}: {got} bad (want {want})")
    return 1 if failed else 0


def main(argv):
    if argv[1:] == ["--self-test"]:
        return self_test()
    if len(argv) < 2 or argv[1].startswith("-"):
        print(__doc__.strip().splitlines()[2].strip(), file=sys.stderr)
        return 2
    bad = []
    for path in argv[1:]:
        with open(path) as f:
            bad += [(path, *b) for b in duplicates(yaml.safe_load_all(f))]
    for path, where, why in bad:
        print(f"{path}: {where}: {why}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
