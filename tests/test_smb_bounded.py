"""Bounded SMB transfer. No share and no whole-stream buffers."""
import hashlib
import unittest

from k8ator.smb_bounded import bounded_copy, compare_chunked, transfer_stream


def _blob(size, salt=3):
    return bytes((salt + i) % 251 for i in range(size))


class TransferTests(unittest.TestCase):
    def test_short_reads_hash_without_keeping_the_object(self):
        source = _blob(10)
        seen = []

        def read_at(offset, want):
            piece = source[offset:offset + min(3, want)]
            seen.append(len(piece))
            return piece

        written = {}

        def write_at(offset, data):
            self.assertLessEqual(len(data), 4)
            written[offset] = data
            return len(data)

        finished = []
        result = transfer_stream(read_at, write_at, lambda size: finished.append(size) or True, lambda: None, 10, 4)
        self.assertEqual(result["outcome"], "copied")
        self.assertFalse(result["promotable"])
        self.assertFalse(result["cutoverEligible"])
        self.assertEqual(result["sha256"], hashlib.sha256(source).hexdigest())
        self.assertLessEqual(result["max_buffer"], 3)
        self.assertGreater(result["short_reads"], 0)
        self.assertEqual(finished, [10])
        self.assertEqual(b"".join(written[k] for k in sorted(written)), source)

    def test_early_eof_and_short_write_do_not_finish_or_promote(self):
        def empty(offset, want):
            return b""
        aborted = []
        early = transfer_stream(empty, lambda offset, data: len(data), lambda size: None, lambda: aborted.append("eof"), 8, 4)
        self.assertEqual(early["reason"], "early-eof")
        self.assertFalse(early["finished"])
        self.assertFalse(early["promotable"])
        self.assertEqual(aborted, ["eof"])

        def reader(offset, want):
            return b"abcd"

        def short(offset, data):
            return 1
        aborted.clear()
        partial = transfer_stream(reader, short, lambda size: None, lambda: aborted.append("write"), 4, 4)
        self.assertEqual(partial["reason"], "short-write")
        self.assertFalse(partial["finished"])
        self.assertFalse(partial["promotable"])

    def test_interrupt_then_retry_stays_unpromotable_and_preserves_a_sibling(self):
        source = _blob(9, 9)
        sibling = b"SENTINEL"
        store = {":keep:$DATA": sibling}

        def client_for(fail_after):
            class Client:
                def list_streams(self, endpoint, cred, path):
                    if "/src/" in path:
                        return "NT_STATUS_OK", [{"name": "::$DATA", "size": len(source)}, {"name": ":empty:$DATA", "size": 0}]
                    return "NT_STATUS_OK", []
                def open_reader(self, endpoint, cred, path, name):
                    if "/src/" in path:
                        blob = source if name == "::$DATA" else b""
                    else:
                        blob = store.get(name, b"")
                    def read_at(offset, want):
                        return blob[offset:offset + want]
                    return read_at, lambda: None
                def open_writer(self, endpoint, cred, path, name):
                    buf = bytearray(store.get(name, b""))
                    closed = {"v": False}
                    def write_at(offset, data):
                        if offset > len(buf):
                            buf.extend(b"\x00" * (offset - len(buf)))
                        buf[offset:offset + len(data)] = data
                        store[name] = bytes(buf)
                        return len(data)
                    def finish(size):
                        store[name] = bytes(buf[:size])
                        closed["v"] = True
                        return True
                    def abort():
                        closed["v"] = True
                    return write_at, finish, abort
            return Client()

        plan = {
            "profile": "smb-warm", "mode": "warm", "chunk_size": 4, "fail_after_chunks": 1,
            "endpoint": {"namespace": "example-smb", "address": "192.0.2.153", "port": 445},
            "credential": {"namespace": "example-smb", "name": "smb-accounts", "username_key": "username", "password_key": "provision-pass", "domain_key": "domain"},
            "source": {"handle": "a", "pvc_uid": "1", "share": "share-a", "subdir": "src", "path": "example-smb/src/smb-src/job-b/base.bin"},
            "target": {"handle": "b", "pvc_uid": "2", "share": "share-b", "subdir": "dst", "path": "example-smb/dst/smb-dst/job-b/base.bin"},
            "staging_prefix": "example-smb/dst/smb-dst/job-b",
        }
        first = bounded_copy(plan, client_for(1))
        self.assertTrue(first["partial"])
        self.assertFalse(first["promotable"])
        self.assertFalse(first["cutoverEligible"])
        self.assertEqual(store[":keep:$DATA"], sibling)
        self.assertNotIn("::$DATA", first["streams_written"])
        second_plan = dict(plan)
        second_plan.pop("fail_after_chunks")
        second = bounded_copy(second_plan, client_for(None))
        self.assertFalse(second["promotable"])
        self.assertFalse(second["cutoverEligible"])
        self.assertEqual(store["::$DATA"], source)
        self.assertEqual(store[":empty:$DATA"], b"")
        self.assertEqual(store[":keep:$DATA"], sibling)
        self.assertIn("::$DATA", second["streams_written"])

    def test_compare_does_not_require_the_whole_object(self):
        source = _blob(7, 4)
        def read_at(offset, want):
            return source[offset:offset + min(2, want)]
        same = compare_chunked(read_at, read_at, 7, 5)
        self.assertTrue(same["equal"])
        self.assertEqual(same["sha256"], hashlib.sha256(source).hexdigest())
        self.assertLessEqual(same["max_buffer"], 5)
        self.assertTrue(same["verified"])
        def shorter(offset, want):
            return b""
        early = compare_chunked(read_at, shorter, 7, 5)
        self.assertFalse(early["equal"])
        self.assertEqual(early["reason"], "early-eof")
        self.assertFalse(early["promotable"])


class VerifyTests(unittest.TestCase):
    def _plan(self):
        return {
            "profile": "smb-warm", "mode": "warm", "chunk_size": 4,
            "endpoint": {"namespace": "example-smb", "address": "192.0.2.153", "port": 445},
            "credential": {"namespace": "example-smb", "name": "smb-accounts", "username_key": "username", "password_key": "provision-pass", "domain_key": "domain"},
            "source": {"handle": "a", "pvc_uid": "1", "share": "share-a", "subdir": "src", "path": "example-smb/src/smb-src/job-b/base.bin"},
            "target": {"handle": "b", "pvc_uid": "2", "share": "share-b", "subdir": "dst", "path": "example-smb/dst/smb-dst/job-b/base.bin"},
            "staging_prefix": "example-smb/dst/smb-dst/job-b",
        }

    def test_zero_and_extra_tail_are_not_vacuous(self):
        calls = {"n": 0}

        def empty(offset, want):
            calls["n"] += 1
            return b""

        zero = compare_chunked(empty, empty, 0, 4)
        self.assertTrue(zero["verified"])
        self.assertGreaterEqual(calls["n"], 2)

        def tail(offset, want):
            return b"X"

        self.assertEqual(compare_chunked(tail, empty, 0, 4)["reason"], "extra-tail")
        source = b"abcd"

        def src(offset, want):
            return source[offset:offset + want]

        def dst_tail(offset, want):
            if offset >= len(source):
                return b"Z"
            return source[offset:offset + want]

        self.assertEqual(compare_chunked(src, dst_tail, 4, 4)["reason"], "extra-tail")

    def test_asymmetric_fragments_match_and_changed_bytes_do_not(self):
        source = b"abcde"

        def by_one(offset, want):
            return source[offset:offset + 1]

        def by_three(offset, want):
            return source[offset:offset + min(3, want)]

        match = compare_chunked(by_one, by_three, 5, 4)
        self.assertTrue(match["verified"])
        self.assertEqual(match["reason"], "eof")

        def changed(offset, want):
            data = bytearray(source[offset:offset + min(want, len(source) - offset)])
            if data:
                data[-1] ^= 1
            return bytes(data)

        differ = compare_chunked(by_one, changed, 5, 4)
        self.assertEqual(differ["reason"], "differ")
        self.assertFalse(differ["verified"])

    def test_failed_readback_is_written_but_not_verified(self):
        from k8ator.smb_bounded import bounded_copy
        closed = []

        class Client:
            def list_streams(self, endpoint, cred, path):
                return "NT_STATUS_OK", [{"name": "::$DATA", "size": 4}]

            def open_reader(self, endpoint, cred, path, name):
                closed.append("open-read")

                def read_at(offset, want):
                    blob = b"abcd" if "/src/" in path else b"zzzz"
                    if offset >= 4:
                        return b""
                    return blob[offset:offset + want]

                def close():
                    closed.append("close-read")

                return read_at, close

            def open_writer(self, endpoint, cred, path, name):
                return (lambda offset, data: len(data), lambda size: closed.append("finish") or True, lambda: closed.append("abort"))

            def query_security(self, endpoint, cred, path, portion):
                return "NT_STATUS_OK", None

        receipt = bounded_copy(self._plan(), Client())
        self.assertEqual(receipt["streams_written"], ["::$DATA"])
        self.assertEqual(receipt["streams_verified"], [])
        self.assertEqual(receipt["verified_count"], 0)
        self.assertEqual(receipt["sacl"]["outcome"], "unsupported")
        self.assertFalse(receipt["sacl"]["passed"])
        self.assertTrue(receipt["partial"])
        self.assertFalse(receipt["promotable"])
        self.assertIn("finish", closed)
        self.assertIn("close-read", closed)

    def test_open_failures_close_the_earlier_handle(self):
        from k8ator.smb_bounded import bounded_copy
        closed = []

        class BoomWriter:
            def list_streams(self, endpoint, cred, path):
                return "NT_STATUS_OK", [{"name": "::$DATA", "size": 4}]

            def open_reader(self, endpoint, cred, path, name):
                return (lambda offset, want: b"abcd"[offset:offset + want]), lambda: closed.append("reader")

            def open_writer(self, endpoint, cred, path, name):
                raise RuntimeError("writer open failed")

        with self.assertRaises(RuntimeError):
            bounded_copy(self._plan(), BoomWriter())
        self.assertEqual(closed, ["reader"])

        closed.clear()
        state = {"reads": 0}

        class BoomReadback:
            def list_streams(self, endpoint, cred, path):
                return "NT_STATUS_OK", [{"name": "::$DATA", "size": 4}]

            def open_reader(self, endpoint, cred, path, name):
                state["reads"] += 1
                token = state["reads"]
                if token == 3:
                    raise RuntimeError("readback source open failed")

                def read_at(offset, want):
                    return b"abcd"[offset:offset + want] if offset < 4 else b""

                def close():
                    closed.append(token)

                return read_at, close

            def open_writer(self, endpoint, cred, path, name):
                return (lambda offset, data: len(data), lambda size: True, lambda: None)

        with self.assertRaises(RuntimeError):
            bounded_copy(self._plan(), BoomReadback())
        self.assertEqual(closed, [1, 2])


class StreamDosTests(unittest.TestCase):
    def _plan(self):
        return {
            "profile": "smb-warm", "mode": "warm", "chunk_size": 4,
            "endpoint": {"namespace": "example-smb", "address": "192.0.2.153", "port": 445},
            "credential": {"namespace": "example-smb", "name": "smb-accounts", "username_key": "username", "password_key": "provision-pass", "domain_key": "domain"},
            "source": {"handle": "a", "pvc_uid": "1", "share": "share-a", "subdir": "src", "path": "example-smb/src/smb-src/job-b/base.bin"},
            "target": {"handle": "b", "pvc_uid": "2", "share": "share-b", "subdir": "dst", "path": "example-smb/dst/smb-dst/job-b/base.bin"},
            "staging_prefix": "example-smb/dst/smb-dst/job-b",
        }

    def _client(self, refuse=None, dos=0x23, dest_dos=None):
        source = {"::$DATA": b"abcd", ":note:$DATA": b"short", ":empty:$DATA": b""}
        store = {}
        dos_bits = {"src": dos, "dst": 0 if dest_dos is None else dest_dos}
        calls = {"write_dos": [], "reads": 0}

        class Client:
            def list_streams(self, endpoint, cred, path):
                if "/src/" in path:
                    return "NT_STATUS_OK", [{"name": name, "size": len(blob)} for name, blob in source.items()]
                return "NT_STATUS_OK", [{"name": name, "size": len(blob)} for name, blob in store.items()]

            def read_dos(self, endpoint, cred, path):
                return dos_bits["src" if "/src/" in path else "dst"]

            def write_dos(self, endpoint, cred, path, mask):
                calls["write_dos"].append(mask)
                dos_bits["dst"] = mask
                return dos_bits["dst"]

            def open_reader(self, endpoint, cred, path, name):
                blob = source[name] if "/src/" in path else store.get(name, b"")

                def read_at(offset, want):
                    calls["reads"] += 1
                    if offset >= len(blob):
                        return b""
                    return blob[offset:offset + want]

                return read_at, lambda: None

            def open_writer(self, endpoint, cred, path, name):
                if refuse == name:
                    from k8ator.smb_bounded import StreamRefused
                    raise StreamRefused("NTSTATUS_0xc0000022")
                buf = bytearray(store.get(name, b""))

                def write_at(offset, data):
                    if offset > len(buf):
                        buf.extend(b"\x00" * (offset - len(buf)))
                    buf[offset:offset + len(data)] = data
                    store[name] = bytes(buf)
                    return len(data)

                def finish(size):
                    store[name] = bytes(buf[:size])
                    return True

                return write_at, (finish), (lambda: None)

        return Client(), source, store, calls

    def test_named_streams_and_dos_bits_verify_without_opening_cutover(self):
        from k8ator.smb_bounded import bounded_copy, verify_readonly
        client, source, store, calls = self._client()
        receipt = bounded_copy(self._plan(), client)
        self.assertTrue(receipt["complete"])
        self.assertFalse(receipt["promotable"])
        self.assertFalse(receipt["cutoverEligible"])
        self.assertEqual(store, source)
        self.assertEqual(receipt["dos"]["verified"], True)
        self.assertEqual(receipt["dos"]["destination"], 0x23)
        self.assertLessEqual(receipt["max_buffer"], 4)
        self.assertEqual(calls["write_dos"], [0x23])
        expected = [
            {"name": name, "size": len(blob), "sha256": hashlib.sha256(blob).hexdigest()}
            for name, blob in source.items()
        ]
        seen = verify_readonly(client, {}, {}, self._plan()["target"]["path"], expected, 4, 0x23)
        self.assertTrue(seen["ok"])
        self.assertEqual(seen["writes"], 0)
        self.assertEqual(seen["dos"], 0x23)
        self.assertEqual([row["name"] for row in seen["streams"]], ["::$DATA", ":note:$DATA", ":empty:$DATA"])
        self.assertEqual([row["size"] for row in seen["streams"]], [4, 5, 0])
        self.assertTrue(all(row["verified"] for row in seen["streams"]))
        self.assertEqual(calls["write_dos"], [0x23])

    def test_destination_refusal_blocks_later_streams(self):
        from k8ator.smb_bounded import bounded_copy
        client, _source, store, calls = self._client(refuse=":note:$DATA")
        receipt = bounded_copy(self._plan(), client)
        self.assertFalse(receipt["complete"])
        self.assertFalse(receipt["promotable"])
        self.assertFalse(receipt["cutoverEligible"])
        self.assertNotIn(":note:$DATA", store)
        self.assertNotIn(":empty:$DATA", store)
        reasons = [item.get("reason") for item in receipt["outcomes"]]
        self.assertIn("destination-refused", reasons)
        self.assertEqual(calls["write_dos"], [])

    def test_dos_mismatch_blocks_completion(self):
        from k8ator.smb_bounded import bounded_copy
        client, _source, _store, _calls = self._client()
        client.write_dos = lambda endpoint, cred, path, mask: 0x20
        receipt = bounded_copy(self._plan(), client)
        self.assertFalse(receipt["complete"])
        self.assertFalse(receipt["dos"]["verified"])
        self.assertEqual(receipt["dos"]["destination"], 0x20)

    def test_empty_reads_retry_a_bounded_number_of_times(self):
        from k8ator.smb_bounded import READ_ATTEMPTS, transfer_stream
        state = {"n": 0}

        def flaky(offset, want):
            state["n"] += 1
            if state["n"] < READ_ATTEMPTS:
                return b""
            return b"abcd"[offset:offset + want]

        copied = transfer_stream(flaky, lambda offset, data: len(data), lambda size: True, lambda: None, 4, 4)
        self.assertEqual(copied["outcome"], "copied")
        self.assertEqual(state["n"], READ_ATTEMPTS)
        state["n"] = 0
        aborted = []
        early = transfer_stream(lambda offset, want: b"", lambda offset, data: len(data), lambda size: True, lambda: aborted.append(1), 4, 4)
        self.assertEqual(early["reason"], "early-eof")
        self.assertEqual(aborted, [1])
        self.assertFalse(early["finished"])
