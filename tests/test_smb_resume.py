import json
import unittest
from unittest.mock import patch

from k8ator import smb_resume as resume, smb_dashboard, smb_auto


class ResumeTests(unittest.TestCase):
    def setUp(self):
        self.req = dict(phase="seed", binding="b"*64, grant="a"*64, challenge="c"*64)
        self.settings = dict(binding=self.req["binding"], pair={"namespace": "example"}, status={},
                             pins={s: dict(id=s, generation="1") for s in ("source", "destination")})

    def answer(self, request, *, timeout):
        return dict(request, resumeProtocol=resume.PROTOCOL, oldWritersDrained=True, continuousProtection=True,
                    source=dict(self.settings["pins"]["source"], accessVerified=True, state="ready"),
                    destination=dict(self.settings["pins"]["destination"], accessVerified=True, state="exclusive"))


    @patch.dict("os.environ", {}, clear=True)
    def test_worker_rejects_standalone_launch(self):
        from k8ator.smb_kubernetes import require_data_pod
        with self.assertRaisesRegex(ValueError, "Kubernetes Pod"):
            require_data_pod()

    @patch.dict("os.environ", {"KUBERNETES_SERVICE_HOST":"kubernetes", "KUBERNETES_SERVICE_PORT":"443"}, clear=True)
    def test_worker_transport_warning_cannot_pollute_success_or_failure_receipt(self):
        import io
        import logging

        def noisy_copy(*args, **kwargs):
            logging.getLogger("smbprotocol.transport").warning("connection reset during reconnect")
            if fail:
                raise ConnectionResetError()
            return {"reconnects": 1}

        self.addCleanup(logging.disable, logging.root.manager.disable)
        for fail in (False, True):
            logging.disable(logging.NOTSET)
            logs = io.StringIO()
            with patch("sys.argv", ["smb_dashboard", "worker"]), patch("os.umask"), \
                    patch("sys.stdout", logs), patch("sys.stderr", logs), \
                    patch.object(smb_dashboard, "read", return_value={}), \
                    patch.object(smb_dashboard.smb_portable, "stage", side_effect=noisy_copy), \
                    self.assertRaises(SystemExit) as end:
                smb_dashboard.main()
            self.assertEqual(end.exception.code, int(fail))
            self.assertEqual(json.loads(logs.getvalue()), {"issue": "copy"} if fail else {"reconnects": 1})


    def test_ambiguous_write_checked_against_sent_bytes_and_both_fresh_reads(self):
        prefix = resume.Prefix()
        prefix.digest.update(b"abc")
        prefix.count, prefix.pending = 3, b"def"

        def reader(data):
            return lambda pos, size: data[pos:pos+min(size, 2)]

        source = reader(b"abcdefg")
        import copy
        for size in range(3, 7):
            progress = copy.copy(prefix)
            progress.check(source, reader(b"abcdef"[:size]), size)
            self.assertEqual(progress.count, size)
            self.assertFalse(progress.pending)
        for src, dst, size in ((b"abcdef", b"ab", 2), (b"abcdefg", b"abcdefg", 7),
                               (b"azc", b"abc", 3), (b"abc", b"abd", 3), (b"abc", b"abc!", 3),
                               (b"abd", b"abd", 3), (b"abcd", b"abce", 4), (b"ab", b"abc", 3)):
            with self.subTest(dst=dst), self.assertRaises(ValueError):
                prefix.check(reader(src), reader(dst), size)

    def test_no_changed_file_identity_acl_or_stream_set(self):
        progress = resume.FileProgress()
        with patch.object(resume, "identity", side_effect=lambda x: x), patch.object(resume, "metadata") as meta:
            progress.pin(1, 2, {}, "a", "b")
            progress.disconnected = True
            progress.streams = {resume.MAIN: resume.Prefix()}
            meta.return_value = {"streams": {resume.MAIN: 0}}
            for args in ((3, 2, {}, "a", "b"), (1, 3, {}, "a", "b"), (1, 2, {"changed": 1}, "a", "b"),
                         (1, 2, {}, "z", "b"), (1, 2, {}, "a", "z")):
                with self.assertRaises(ValueError):
                    progress.pin(*args)
            meta.return_value["streams"][":unexpected:$DATA"] = 1
            with self.assertRaises(ValueError):
                progress.pin(1, 2, {}, "a", "b")
