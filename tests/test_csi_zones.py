import unittest

from k8ator.static_volume import required_hostname, topology_reasons


def disk(*zones, key="topology.kubernetes.io/zone", op="In"):
    spec = {"csi": {"driver": "storage.example", "volumeHandle": "fixture"}}
    if zones:
        field = {"key": key, "operator": op, "values": list(zones)}
        spec["nodeAffinity"] = {"required": {"nodeSelectorTerms": [{"matchExpressions": [field]}]}}
    return {"spec": spec}


class CSIZones(unittest.TestCase):
    def test_unrestricted_peer_and_intersection(self):
        a = disk("east-a", "east-b")
        for peer in (disk(), disk("east-b", "east-c")):
            self.assertEqual(topology_reasons(a, peer), [])
            self.assertEqual(topology_reasons(peer, a), [])
        self.assertIsNone(required_hostname(a)[0])
        self.assertTrue(topology_reasons(a, disk("west-c")))

    def test_never_treat_a_zone_as_a_host(self):
        for bad in (disk("a", key="zone"), disk("a", op="NotIn"), disk(""),
                    disk("a", key="kubernetes.io/hostname"), disk("a b")):
            self.assertTrue(topology_reasons(bad, disk("a")))
        local = disk("a")
        del local["spec"]["csi"]
        local["spec"]["local"] = {"path": "/test"}
        self.assertTrue(topology_reasons(local, disk()))
        self.assertTrue(topology_reasons(local, disk("a")))

    def test_additional_term_or_field_refused(self):
        for bad in ("term", "field", "expr"):
            volume = disk("a")
            terms = volume["spec"]["nodeAffinity"]["required"]["nodeSelectorTerms"]
            if bad == "term":
                terms.append({})
            elif bad == "expr":
                terms[0]["matchExpressions"].append({"key": "extra"})
            else:
                terms[0]["matchFields"] = [{"key": "metadata.name"}]
            self.assertTrue(topology_reasons(volume, disk()))
