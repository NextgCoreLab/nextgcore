"""No overlay may use the network calls an OpenShift node refuses a container
(#2588): a bridge (the node may not have the module, and a pod must not load it),
`ip netns exec` and `ip -n` (they mount /sys, which SELinux refuses). A routed
veth pair and `nsenter --net` do the same on every platform.

    cd deploy/eks/lib && python3 -m unittest -v test_overlay_netns
"""

import pathlib
import re
import unittest

# CI names this module only: its run has the checks of these two as well.
from test_own_address import OwnAddress  # noqa: F401
from test_pod_ports import PodPorts  # noqa: F401

EKS = pathlib.Path(__file__).resolve().parent.parent
REFUSED = re.compile(r"\bip\s+(?:-\w+\s+)*(?:netns\s+exec\b|-n(?:etns)?\s)|\btype\s+bridge\b")


def hits(text):
    """(line number, line) of every refused call outside a comment line."""
    return [(n, l.strip()) for n, l in enumerate(text.splitlines(), 1)
            if not l.lstrip().startswith("#") and REFUSED.search(l)]


class OverlayNetns(unittest.TestCase):
    def test_the_pattern(self):
        for bad in ("ip netns exec a sh", "exec ip netns exec $id setpriv", "ip -n a link set lo up",
                    "ip -4 -n a addr", "ip -netns a addr", "ip link add br type bridge"):
            self.assertTrue(hits("  " + bad), bad)
        for ok in ("ip netns add a", "ip netns del a", "nsenter --net=/var/run/netns/a ip link set lo up",
                   "# no `ip netns exec`", "ip -4 -o addr show", "tcpdump -i up -nn",
                   "ip link add a type veth peer name b netns c"):
            self.assertFalse(hits("  " + ok), ok)

    def test_overlays(self):
        files = [p for d in ("overlays", "components", "profiles", "platforms") for p in (EKS / d).rglob("*")
                 if p.suffix in (".yaml", ".sh") and not p.name.startswith("test-")]
        self.assertTrue(any(p.name == "eas.yaml" for p in files), "no overlay found")
        found = [f"{p.relative_to(EKS)}:{n}: {l}" for p in files for n, l in hits(p.read_text())]
        self.assertEqual(found, [])


if __name__ == "__main__":
    unittest.main()
