import hashlib
import io
import os
import tempfile
import unittest
from unittest.mock import Mock
from k8ator.remote_block import CHUNK,FRAME,send_frames,receive_frames,header_in,header_out


class StreamTests(unittest.TestCase):
    def setUp(self):
        self.src=tempfile.TemporaryFile();self.dst=tempfile.TemporaryFile()
        self.addCleanup(self.src.close);self.addCleanup(self.dst.close)
        self.payload=b"a"*CHUNK+bytes(CHUNK)+b"last"
        self.src.write(self.payload);self.src.flush()
        self.dst.write(b"a"*CHUNK+b"b"*CHUNK+b"last");self.dst.flush()
        self.wire=io.BytesIO();self.validate=Mock()
        send_frames(self.wire,self.src.fileno(),len(self.payload),self.validate)
        self.wire.seek(0)

    def test_changed_zero_extent_is_replayed_and_then_skipped(self):
        def put(offset,data):
            self.assertEqual(offset,CHUNK);os.pwrite(self.dst.fileno(),data,offset)
        got=receive_frames(self.wire,self.dst.fileno(),len(self.payload),put)
        self.assertEqual(got["bytesWritten"],CHUNK)
        self.assertEqual(got["sourceSha256"],hashlib.sha256(self.payload).hexdigest())
        self.wire.seek(0)
        self.assertEqual(receive_frames(self.wire,self.dst.fileno(),len(self.payload),None)["bytesDifferent"],0)
        self.validate.assert_called_once()

    def test_wrong_offset_checksum_or_truncated_footer_does_not_verify(self):
        body=self.wire.getvalue()
        for wire in (b"\\xff"+body[1:],body[:FRAME.size]+b"z"+body[FRAME.size+1:],body[:-1]):
            with self.subTest(length=len(wire)), self.assertRaises(ValueError):
                receive_frames(io.BytesIO(wire),self.dst.fileno(),len(self.payload),None)

    def test_header_limit(self):
        packet=io.BytesIO();header_out(packet,{"generation":"x"});packet.seek(0);self.assertEqual(header_in(packet),{"generation":"x"})
        with self.assertRaises(ValueError):
            header_out(packet,{"large":"x"*8500})

    def test_windowed_stream_sends_only_changed_payload_and_rechecks_tail(self):
        import socket
        from concurrent.futures import ThreadPoolExecutor
        from k8ator.remote_block import inspect_tail, receive_delta, send_delta
        payload = b"A" * (10 * CHUNK) + b"end"
        self.src.seek(0); self.src.write(payload); self.src.truncate(); self.src.flush()
        self.dst.seek(0); self.dst.write(payload + b"bad-tail"); self.dst.flush()
        os.pwrite(self.dst.fileno(), b"X", 9 * CHUNK)
        for expected in (CHUNK, 0):
            with ThreadPoolExecutor(1) as pool:
                a, b = socket.socketpair()
                with a, b, a.makefile("rwb") as sender, b.makefile("rwb") as receiver:
                    a.settimeout(5); b.settimeout(5)
                    task = pool.submit(send_delta, sender, self.src.fileno(), len(payload), self.validate)
                    output = receive_delta(receiver, self.dst.fileno(), len(payload),
                                           lambda off, data: os.pwrite(self.dst.fileno(), data, off))
                    task.result(timeout=5)
            self.assertEqual(output["payloadBytes"], expected)
            self.assertEqual(output["sourceSha256"], hashlib.sha256(payload).hexdigest())
        self.assertEqual(inspect_tail(self.dst.fileno(), len(payload), len(payload) + 8), 8)
        self.assertEqual(inspect_tail(self.dst.fileno(), len(payload), len(payload) + 8,
                                     lambda off, data: os.pwrite(self.dst.fileno(), data, off)), 8)
        self.assertEqual(inspect_tail(self.dst.fileno(), len(payload), len(payload) + 8), 0)
