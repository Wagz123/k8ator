import copy
import unittest
from k8ator.handoff_guard import render, verify_guard, RESOURCE_TYPES
from k8ator.nfs4_qualify import QualificationError
from k8ator.nfs4_binding import CONTRACT


class AdmissionGuardTests(unittest.TestCase):
    def setUp(self):
        self.binding = {"contract":CONTRACT,"namespace":"tenant","namespaceUid":"uid","runId":"move",
                        "source":{"claim":"source","pv":"pv-one"},"destination":{"claim":"dest","pv":"pv-two"}}
        self.specs = render(self.binding, "migration-system", "executor")
        self.live = {}
        for doc in self.specs:
            item = copy.deepcopy(doc)
            item["metadata"].update(uid="uid-"+item["kind"]+item["metadata"]["name"], generation=1)
            item["status"] = {"observedGeneration":1,"typeChecking":{}}
            self.live[RESOURCE_TYPES[item["kind"]]+"/"+item["metadata"]["name"]] = item

    def verify(self, expected=None):
        return verify_guard(lambda path:self.live["/".join(path.split("/")[-2:])], self.specs, expected)

    def test_guard_pins_enforcement_and_uids(self):
        ids = self.verify()
        self.assertEqual(len(ids), 6)
        binding = next(item for item in self.live.values() if item["kind"].endswith("Binding"))
        binding["metadata"]["uid"] += "-new"
        with self.assertRaisesRegex(QualificationError, "UID changed"):
            self.verify(ids)
        binding["spec"]["validationActions"] = ["Warn"]
        with self.assertRaisesRegex(QualificationError, "enforcement"):
            self.verify()

    def test_policy_must_be_observed_and_type_checked(self):
        item = next(iter(self.live.values()))
        for change in ({"observedGeneration":0},{"typeChecking":{"expressionWarnings":[{"warning":"untyped"}]}}):
            with self.subTest(change=change):
                item["status"]={"observedGeneration":1,"typeChecking":{},**change}
                with self.assertRaisesRegex(QualificationError,"not validated"):
                    self.verify()

    def test_operator_namespace_is_separate(self):
        with self.assertRaises(QualificationError):
            render(self.binding, "tenant", "executor")

    def test_admission_check_waits_for_the_specific_policy_denial(self):
        from unittest.mock import Mock, patch
        from k8ator.block_cutover import ApiStatusError
        from k8ator.guard_probe import ANNOTATION, config_map, prove_enforcement
        import json
        api = Mock()
        cm = config_map(self.specs, "migration-system")
        cm["metadata"]["uid"] = "check-uid"
        api.get.return_value = cm
        attempts = []
        def admission(path, body):
            self.assertTrue(path.endswith("?dryRun=All"))
            name = body["metadata"]["annotations"][ANNOTATION]
            attempts.append(name)
            if len(attempts) > 1:
                raise ApiStatusError("PUT", path, 422, json.dumps({"message":f"test is forbidden: ValidatingAdmissionPolicy '{name}' with binding '{name}' denied request: k8ator-enforced-{name}"}))
            return body
        api.replace.side_effect = admission
        with patch("k8ator.guard_probe.time.sleep"):
            prove_enforcement(api, self.specs, "migration-system")
        self.assertEqual(len(attempts), 4)
        self.assertNotIn("annotations", cm["metadata"])
        api.replace.side_effect = ApiStatusError('PUT','probe',403,json.dumps({'message':'RBAC forbidden k8ator-enforced-'+attempts[0]}))
        with self.assertRaises(ApiStatusError):
            prove_enforcement(api,self.specs,"migration-system")
        api.replace.side_effect = None
        with self.assertRaisesRegex(QualificationError, "accepted"):
            prove_enforcement(api,self.specs,"migration-system",timeout=0)
