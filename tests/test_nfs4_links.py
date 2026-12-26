import os
import tempfile
import unittest
from pathlib import Path
from k8ator.nfs4_links import StageLinks, LinkIndex
from k8ator.nfs4_qualify import QualificationError
from k8ator.nfs4_tree import verify_stage


class HardLinkTests(unittest.TestCase):
    def test_topology_depends_on_paths_and_relations_only(self):
        def topology(groups):
            with LinkIndex() as links:
                for inode, members in groups.items():
                    for path, count in members:
                        links.observe(inode, path, count)
                return links.topology()
        groups = {1: [(b'a', 2), (b'd\0x', 2)], 3: [(b'b', 2), (b'd\0y', 2)]}
        renamed_inodes = {12: list(reversed(groups[3])), 30: groups[1]}
        self.assertEqual(topology(groups), topology(renamed_inodes))
        other = {1: [(b'b', 2), (b'd\0x', 2)], 3: [(b'a', 2), (b'd\0y', 2)]}
        self.assertNotEqual(topology(groups)['hardlinkDigest'], topology(other)['hardlinkDigest'])
        self.assertEqual(topology(groups)['hardlinkAliases'], 2)
        with self.assertRaisesRegex(QualificationError, 'outside'):
            topology({1: [(b'only-visible-name', 2)]})

    def test_destination_alias_is_created_once(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root/'directory').mkdir()
            first = root/'directory'/'file'
            first.write_bytes(b'data')
            fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
            try:
                links = StageLinks(fd)
                self.assertFalse(links.link_existing(42, fd, b'alias'))
                st = first.stat()
                links.remember(42, b'directory\0file', st.st_dev, st.st_ino)
                self.assertTrue(links.link_existing(42, fd, b'alias'))
                self.assertTrue(first.samefile(root/'alias'))
                with self.assertRaises(FileExistsError):
                    links.link_existing(42, fd, b'alias')
            finally:
                links.close()
                os.close(fd)

    def test_missing_or_downgraded_scope_refuses_before_mounting(self):
        for receipt in ({'contract':'k8ator.nfs4-tree.v4','selinuxLabelsAssessed':False},
                        {'contract':'k8ator.nfs4-tree.v2','hardlinkDigest':'e'*64}):
            with self.assertRaisesRegex(QualificationError,'hard-link'):
                verify_stage('/missing','/missing',dict(receipt,staged=True))
