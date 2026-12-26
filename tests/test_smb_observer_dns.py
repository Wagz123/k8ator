"""A temporary resolver failure must not cause duplicate verifier operations."""
import socket
import ssl
import unittest
from unittest.mock import patch

from k8ator import replica_handoff as hand


class ObserverDNSTests(unittest.TestCase):
    def setUp(self):
        with patch.object(hand.ssl, "create_default_context"):
            self.client = hand.Observer(dict(url="https://smb-verify.namespace.svc:8443/verify",
                                             token="t" * 48, ca="test"))
        https = patch.object(hand.http.client, "HTTPSConnection")
        self.connection = https.start().return_value
        self.addCleanup(https.stop)
        time = patch.object(hand, "time")
        self.clock = time.start()
        self.addCleanup(time.stop)
        self.clock.monotonic.return_value = 0
        response = self.connection.getresponse.return_value
        response.status = 200
        response.read.return_value = b'{"accepted":true}'

    def test_negative_and_temporary_answer_before_one_post(self):
        conn = self.connection
        conn.connect.side_effect = [socket.gaierror(socket.EAI_NONAME, "negative"),
                                    socket.gaierror(socket.EAI_AGAIN, "temporary"), None]
        self.clock.monotonic.side_effect = [0, 10, 10.25, 11, 11.5]
        self.assertEqual(self.client.post({"arm": True}, timeout=20), {"accepted": True})
        self.assertEqual(conn.connect.call_count, 3)
        self.assertEqual(conn.timeout, 8.5)
        conn.request.assert_called_once_with("POST", "/verify", '{"arm": true}', self.client.headers)
        conn.getresponse.assert_called_once()
        conn.close.assert_called_once()

    def test_persistent_dns_failure_stops_before_request(self):
        conn = self.connection
        conn.connect.side_effect = socket.gaierror(socket.EAI_NONAME, "negative")
        with self.assertRaises(socket.gaierror):
            self.client.post({}, timeout=20)
        self.assertEqual(conn.connect.call_count, 3)
        conn.request.assert_not_called()
        conn.close.assert_called_once()

    def test_lookup_budget_exhausted(self):
        for samples in ([0, 20], [0, 19, 21]):
            self.clock.monotonic.side_effect = samples
            self.connection.reset_mock()
            self.connection.connect.side_effect = socket.gaierror(socket.EAI_AGAIN, "temporary")
            with self.assertRaises(socket.gaierror):
                self.client.post({}, timeout=20)
            self.connection.connect.assert_called_once()
            self.connection.request.assert_not_called()

    def test_other_failures_are_not_retried(self):
        for error in (socket.gaierror(socket.EAI_FAIL, "invalid"), ssl.SSLError(), TimeoutError(),
                      ConnectionRefusedError()):
            self.connection.reset_mock()
            self.connection.connect.side_effect = error
            with self.assertRaises(type(error)):
                self.client.post({}, timeout=20)
            self.connection.connect.assert_called_once()
            self.connection.request.assert_not_called()

    def test_never_replay_after_connect(self):
        conn = self.connection
        for operation in (conn.request, conn.getresponse, conn.getresponse.return_value.read):
            conn.reset_mock()
            operation.side_effect = socket.gaierror(socket.EAI_AGAIN, "late")
            with self.assertRaises(socket.gaierror):
                self.client.post({}, timeout=20)
            conn.connect.assert_called_once()
            conn.request.assert_called_once()
            conn.close.assert_called_once()
            operation.side_effect = None
