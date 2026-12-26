import unittest
from unittest.mock import patch
from urllib.error import HTTPError
from k8ator.__main__ import get_route, snapshot


class PartialInventoryTests(unittest.TestCase):
    def test_forbidden_class_list_preserves_claims_and_reports_separate_scope(self):
        rows={"namespaces":["tenant"],"claims":[{"name":"data"}]}
        denied=HTTPError("https://kubernetes/apis/storage.k8s.io",403,"Forbidden",{},None)
        with patch("k8ator.__main__.inventory",return_value=rows), patch("k8ator.__main__.storage_classes",side_effect=denied):
            data=snapshot(None,["tenant"])
        status,body,_=get_route("/api/inventory",local=False,state=None,current=lambda:data)
        self.assertEqual(status,200)
        self.assertEqual(body["claims"],rows["claims"])
        status,body,_=get_route("/api/storageclasses",local=False,state=None,current=lambda:data)
        self.assertEqual(status,403)
