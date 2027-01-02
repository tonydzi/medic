# SPDX-License-Identifier: MIT
"""Exercise medic's quarantine commands against real files in a fake home.

Run with `python3 scripts/test_medic_heal.py`.
Updated: 2027-01-02. Test author: OpenAI Codex.
"""

from collections import Counter
import errno
import json
import os
from pathlib import Path
import re
import shutil
import tempfile
import unittest
from unittest import mock

import medic_heal as heal


class QuarantineTests(unittest.TestCase):
    """Use the real filesystem and public commands without inspecting live processes."""

    def setUp(self):
        """Give every test its own home, source tree, and quarantine destination."""
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.home = self.root / "home"
        self.source = self.home / "work"
        self.tree = self.source / "stale-output"
        self.quarantine = self.root / "quarantine"
        self.options = {"home": str(self.home),
                        "environ": {"MEDIC_QUARANTINE_DIR": str(self.quarantine)}}
        no_live_processes = mock.patch.object(heal, "psutil", None)
        no_live_processes.start()
        self.addCleanup(no_live_processes.stop)
        self.data = {Path("raw.bin"): b"\x00\xff\x80\n",
                     Path("nested/manifest.json"): b"payload, not the journal\r\n",
                     Path("nested/empty.bin"): b""}
        for relative, content in self.data.items():
            path = self.tree / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)
        (self.tree / "empty-directory").mkdir()

    def run_command(self, command, *args, **kwargs):
        """Capture the exit code and text exposed by a quarantine command."""
        lines = []
        status = command(*args, out=lines.append, **self.options, **kwargs)
        return status, "\n".join(lines)

    def plan_id(self, *paths):
        """Read the confirmation ID a successful plan prints for the caller."""
        paths = paths or (self.tree,)
        status, output = self.run_command(heal.cmd_plan, [str(path) for path in paths])
        self.assertEqual(status, 0, output)
        match = re.search(r"^plan id: ([0-9a-f]{64})$", output, re.MULTILINE)
        self.assertIsNotNone(match, output)
        return match.group(1)

    def apply_plan(self, *paths, **kwargs):
        """Apply a real plan and read the journal named in the command output."""
        paths = paths or (self.tree,)
        status, output = self.run_command(heal.cmd_apply, [str(path) for path in paths],
                                          self.plan_id(*paths), **kwargs)
        self.assertEqual(status, 0, output)
        match = re.search(r"^manifest: (.+)$", output, re.MULTILINE)
        self.assertIsNotNone(match, output)
        manifest_path = Path(match.group(1)).resolve()
        self.assertTrue(manifest_path.is_relative_to(self.quarantine), output)
        return manifest_path, json.loads(manifest_path.read_text(encoding="utf-8"))

    def contents(self, root):
        """Read all regular files below a fixture directory by relative path."""
        return {path.relative_to(root): path.read_bytes() for path in root.rglob("*")
                if not path.is_symlink() and path.is_file()}

    def snapshot(self):
        """Record fixture files, directories, links and modification times for no-write checks."""
        entries = {}
        for path in self.root.rglob("*"):
            metadata = path.lstat()
            content = None
            if path.is_symlink():
                content = os.readlink(path)
            elif path.is_file():
                content = path.read_bytes()
            entries[path.relative_to(self.root)] = (metadata.st_mtime_ns, metadata.st_mode, content)
        return entries

    def make_symlink(self, link, target):
        """Create a directory link in the fixture, skipping hosts that forbid doing so."""
        try:
            link.symlink_to(target, target_is_directory=True)
        except (NotImplementedError, OSError) as exc:
            self.skipTest(f"directory symlinks are unavailable: {exc}")

    def assert_refused(self, path, reason):
        """Check both commands reject the path for the intended reason and leave all fixtures intact."""
        before = self.snapshot()
        status, output = self.run_command(heal.cmd_plan, [str(path)])
        self.assertEqual(status, 2)
        self.assertIn(reason, output)
        self.assertNotIn("plan id:", output)
        status, output = self.run_command(heal.cmd_apply, [str(path)], "0" * 64)
        self.assertEqual(status, 2, output)
        self.assertIn(reason, output)
        self.assertEqual(self.snapshot(), before)

    def test_plan_is_read_only(self):
        """A successful plan reports an ID without making any writes or creating quarantine."""
        before = self.snapshot()
        self.plan_id()
        self.assertEqual(self.snapshot(), before)
        self.assertFalse(self.quarantine.exists())

    def test_apply_refuses_wrong_plan_id(self):
        """A well-formed but incorrect ID leaves all planned files and folders in place."""
        plan_id = self.plan_id()
        wrong_id = ("1" if plan_id[0] == "0" else "0") + plan_id[1:]
        before = self.snapshot()
        status, output = self.run_command(heal.cmd_apply, [str(self.tree)], wrong_id)
        self.assertEqual(status, 2, output)
        self.assertIn("plan id mismatch", output)
        self.assertEqual(self.snapshot(), before)
        self.assertFalse(self.quarantine.exists())

    def test_apply_moves_tree_and_records_every_item(self):
        """Using the displayed ID moves every requested path and journals each as moved."""
        loose_file = self.source / "loose.bin"
        loose_file.write_bytes(b"outside the tree\x00")
        _, manifest = self.apply_plan(self.tree, loose_file)
        items = {Path(item["orig"]): item for item in manifest["items"]}
        self.assertEqual(len(manifest["items"]), 2)
        self.assertEqual({original: item["state"] for original, item in items.items()},
                         {self.tree: "moved", loose_file: "moved"})
        for original in items:
            self.assertFalse(original.exists())
            self.assertTrue(Path(items[original]["dest"]).resolve().is_relative_to(self.quarantine))
        moved_tree = Path(items[self.tree]["dest"])
        self.assertEqual(self.contents(moved_tree), self.data)
        self.assertTrue((moved_tree / "empty-directory").is_dir())
        self.assertEqual(Path(items[loose_file]["dest"]).read_bytes(), b"outside the tree\x00")

    def test_undo_restores_identical_contents(self):
        """Undo restores binary and empty files at their original names and keeps the journal."""
        journal, manifest = self.apply_plan()
        moved_tree = Path(manifest["items"][0]["dest"])
        self.assertFalse(self.tree.exists())
        status, output = self.run_command(heal.cmd_undo, str(journal))
        self.assertEqual(status, 0, output)
        self.assertEqual(self.contents(self.tree), self.data)
        self.assertTrue((self.tree / "empty-directory").is_dir())
        self.assertFalse(moved_tree.exists())
        restored = json.loads(journal.read_text(encoding="utf-8"))
        self.assertEqual([item["state"] for item in restored["items"]], ["restored"])

    def test_undo_refuses_to_replace_recreated_original(self):
        """An occupied original path keeps its new contents and its quarantined predecessor."""
        journal, manifest = self.apply_plan()
        moved_tree = Path(manifest["items"][0]["dest"])
        self.tree.mkdir()
        replacement = b"new data from another process"
        (self.tree / "raw.bin").write_bytes(replacement)
        status, output = self.run_command(heal.cmd_undo, str(journal))
        self.assertEqual(status, 3, output)
        self.assertIn("original path exists again", output)
        self.assertEqual(self.contents(self.tree), {Path("raw.bin"): replacement})
        self.assertEqual(self.contents(moved_tree), self.data)
        saved = json.loads(journal.read_text(encoding="utf-8"))
        self.assertEqual([item["state"] for item in saved["items"]], ["moved"])

    def test_refuses_symlink(self):
        """A symlink is refused and its otherwise eligible target tree stays in place."""
        link = self.source / "link"
        self.make_symlink(link, self.tree)
        self.assert_refused(link, "is a symlink")
        self.assertTrue(link.is_symlink())
        self.assertEqual(self.contents(self.tree), self.data)

    def test_refuses_home_folder(self):
        """The injected home folder remains protected even when it contains eligible children."""
        self.assert_refused(self.home, "is the home folder")

    def test_refuses_path_inside_protected_location(self):
        """Naming a child directory does not bypass the protection of its parent."""
        protected = self.home / ".ssh" / "nested"
        protected.mkdir(parents=True)
        (protected / "fixture").write_bytes(b"fake protected data")
        self.assert_refused(protected, "protected location ~/.ssh")

    def test_refuses_git_repository_root(self):
        """A work tree with a .git directory at its root is refused."""
        git = self.tree / ".git"
        (git / "objects").mkdir(parents=True)
        (git / "refs" / "heads").mkdir(parents=True)
        (git / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
        self.assert_refused(self.tree, "git repository root")

    def test_refuses_synced_folder_marker(self):
        """A .stfolder marker protects a Syncthing root with otherwise eligible contents."""
        (self.tree / ".stfolder").mkdir()
        self.assert_refused(self.tree, "sync marker (.stfolder)")

    def test_refuses_quarantine_root(self):
        """A populated quarantine root cannot itself be quarantined."""
        self.quarantine.mkdir()
        (self.quarantine / "payload").write_bytes(b"already quarantined")
        self.assert_refused(self.quarantine, "is or contains the quarantine root")

    def test_refuses_alternate_spellings_of_protected_path(self):
        """A parent segment or trailing separator cannot hide a protected location."""
        protected = self.home / ".ssh"
        (protected / "nested").mkdir(parents=True)
        (protected / "fixture").write_bytes(b"fake protected data")
        for spelling in (str(protected / "nested" / ".."), str(protected) + "/"):
            with self.subTest(spelling=spelling):
                self.assertEqual(Path(spelling).resolve(), protected)
                self.assert_refused(spelling, "protected location ~/.ssh")

    @unittest.skipIf(os.name == "nt", "symlink/.. path resolution here is POSIX-specific")
    def test_refuses_parent_segment_through_symlink_to_protected_path(self):
        """Symlink traversal before .. must not change which path the command validates."""
        protected = self.home / ".ssh"
        nested = protected / "nested"
        nested.mkdir(parents=True)
        (protected / "target").write_bytes(b"fake protected data")
        (self.source / "target").write_bytes(b"unrelated decoy")
        link = self.source / "link"
        self.make_symlink(link, nested)
        spelling = str(link / ".." / "target")
        self.assertTrue(os.path.samefile(spelling, protected / "target"))
        self.assert_refused(spelling, "protected location ~/.ssh")

    def test_adding_empty_file_invalidates_plan(self):
        """An added file with zero bytes still invalidates approval for the earlier tree."""
        previous_id = self.plan_id()
        (self.tree / "added.bin").write_bytes(b"")
        current_id = self.plan_id()
        self.assertNotEqual(current_id, previous_id)
        before = self.snapshot()
        status, output = self.run_command(heal.cmd_apply, [str(self.tree)], previous_id)
        self.assertEqual(status, 2, output)
        self.assertIn("plan id mismatch", output)
        self.assertEqual(self.snapshot(), before)
        self.assertFalse(self.quarantine.exists())

    def test_cross_volume_round_trip_preserves_file_count_and_bytes(self):
        """The copy-and-move path keeps every payload across source plus quarantine at each step."""
        cross_volume = mock.Mock(side_effect=OSError(errno.EXDEV, "different fixture volume"))
        before = Counter(self.contents(self.source).values())
        self.assertEqual(sum(before.values()), 3)
        journal, manifest = self.apply_plan(rename=cross_volume)
        cross_volume.assert_called()
        cross_volume.reset_mock()
        self.assertFalse(self.tree.exists())
        self.assertEqual([item["state"] for item in manifest["items"]], ["moved"])

        for stage in ("applied", "restored"):
            with self.subTest(stage=stage):
                if stage == "restored":
                    status, output = self.run_command(heal.cmd_undo, str(journal), rename=cross_volume)
                    self.assertEqual(status, 0, output)
                    cross_volume.assert_called()
                source = self.contents(self.source)
                quarantined = self.contents(self.quarantine)
                del quarantined[journal.relative_to(self.quarantine)]
                self.assertEqual(len(source) + len(quarantined), sum(before.values()))
                self.assertEqual(Counter(source.values()) + Counter(quarantined.values()), before)
        self.assertEqual(self.contents(self.tree), self.data)


    def test_apply_default_rename_preserves_late_arrival(self):
        """A file arriving after the destination check survives the default apply move."""
        source = self.tree / "raw.bin"
        original = source.read_bytes()
        arrival = b"created by another writer"
        plan_id = self.plan_id(source)
        lexists = os.path.lexists

        def occupy_after_check(path):
            """Insert the competing file just after observing the quarantine slot is free."""
            exists = lexists(path)
            slot = Path(path)
            if not exists and slot.name == source.name and slot.parents[2] == self.quarantine:
                slot.write_bytes(arrival)
            return exists

        with mock.patch.object(heal.os.path, "lexists", side_effect=occupy_after_check):
            status, output = self.run_command(heal.cmd_apply, [str(source)], plan_id)
        self.assertEqual(status, 3, output)
        self.assertEqual(source.read_bytes(), original)
        match = re.search(r"^manifest: (.+)$", output, re.MULTILINE)
        self.assertIsNotNone(match, output)
        manifest = json.loads(Path(match.group(1)).read_text(encoding="utf-8"))
        item, = manifest["items"]
        self.assertEqual(item["state"], "failed")
        self.assertTrue(item["error"])
        self.assertEqual(Path(item["dest"]).read_bytes(), arrival)

    def test_cross_volume_move_rejects_same_size_corruption(self):
        """An EXDEV copy with matching entry and byte totals cannot replace the original."""
        dest = self.root / "copied-tree"
        cross_volume = mock.Mock(side_effect=OSError(errno.EXDEV, "different fixture volume"))
        corrupted = b"\x01\xff\x80\n"

        def copy_with_changed_byte(src, dst, **kwargs):
            """Copy the fixture normally and change one byte in the copy."""
            result = shutil.copytree(src, dst, **kwargs)
            (Path(dst) / "raw.bin").write_bytes(corrupted)
            return result

        with mock.patch.object(heal, "shutil", wraps=shutil) as copy_tools:
            copy_tools.copytree.side_effect = copy_with_changed_byte
            with self.assertRaisesRegex(OSError, "copy does not match the source"):
                heal.move_verified(str(self.tree), str(dest), rename=cross_volume)
        cross_volume.assert_called_once_with(str(self.tree), str(dest))
        self.assertEqual(self.contents(self.tree), self.data)
        self.assertEqual(self.contents(dest), self.data | {Path("raw.bin"): corrupted})
        original_facts = heal.measure_tree(self.tree)
        copy_facts = heal.measure_tree(dest)
        for key in ("entries", "size"):
            self.assertEqual(copy_facts[key], original_facts[key])

    def test_content_mismatch_checks_bytes_and_entry_names(self):
        """Equal trees match, but a same-size byte edit or a renamed entry is detected."""
        equal_copy = self.root / "equal"
        shutil.copytree(self.tree, equal_copy)
        self.assertEqual(heal.content_mismatch(self.tree, equal_copy), "")

        byte_edit = self.root / "byte-edit"
        shutil.copytree(self.tree, byte_edit)
        (byte_edit / "raw.bin").write_bytes(b"\x01\xff\x80\n")
        self.assertTrue(heal.content_mismatch(self.tree, byte_edit), "same-size byte edit was missed")

        renamed = self.root / "renamed"
        shutil.copytree(self.tree, renamed)
        (renamed / "raw.bin").rename(renamed / "new.bin")
        self.assertTrue(heal.content_mismatch(self.tree, renamed), "renamed entry was missed")

    def test_content_mismatch_checks_link_target_text(self):
        """Links to equal directory contents still differ when their target text changes."""
        (self.tree / "other-directory").mkdir()
        self.make_symlink(self.tree / "link", "empty-directory")
        dest = self.root / "copied-tree"
        shutil.copytree(self.tree, dest, symlinks=True)
        self.assertEqual(heal.content_mismatch(self.tree, dest), "")
        (dest / "link").unlink()
        self.make_symlink(dest / "link", "other-directory")
        self.assertTrue(heal.content_mismatch(self.tree, dest), "changed link target was missed")

    def test_undo_reconciles_move_back_before_journal_write(self):
        """A completed move back with a stale 'moved' journal is recognised as restored."""
        journal, manifest = self.apply_plan()
        item, = manifest["items"]
        self.assertEqual(item["state"], "moved")
        Path(item["dest"]).rename(self.tree)

        status, output = self.run_command(heal.cmd_undo, str(journal))
        self.assertEqual(status, 0, output)
        self.assertNotIn("copy is missing", output.lower())
        saved = json.loads(journal.read_text(encoding="utf-8"))
        self.assertEqual([item["state"] for item in saved["items"]], ["restored"])
        self.assertEqual(self.contents(self.tree), self.data)

    def test_undo_does_not_accept_wrong_size_at_original_path(self):
        """A missing quarantine copy and a wrong-size original remain an undo problem."""
        journal, manifest = self.apply_plan()
        item, = manifest["items"]
        self.assertEqual(item["state"], "moved")
        Path(item["dest"]).rename(self.tree)
        replacement = b"longer than the original binary"
        (self.tree / "raw.bin").write_bytes(replacement)

        status, output = self.run_command(heal.cmd_undo, str(journal))
        self.assertEqual(status, 3, output)
        self.assertIn("quarantined copy is missing", output)
        saved = json.loads(journal.read_text(encoding="utf-8"))
        self.assertEqual([item["state"] for item in saved["items"]], ["moved"])
        self.assertEqual((self.tree / "raw.bin").read_bytes(), replacement)

    def test_list_reports_missing_root_as_empty(self):
        """A quarantine root that has never been created lists zero batches successfully."""
        self.assertFalse(self.quarantine.exists())
        status, output = self.run_command(heal.cmd_list)
        self.assertEqual(status, 0, output)
        self.assertIn("0 batch(es)", output)
        self.assertFalse(self.quarantine.exists())

    def test_list_reports_unreadable_root_as_error(self):
        """A directory listing failure reports its reason instead of claiming zero batches."""
        self.quarantine.mkdir()
        reason = "fixture directory listing denied"
        with mock.patch.object(heal.os, "listdir", side_effect=PermissionError(reason)):
            status, output = self.run_command(heal.cmd_list)
        self.assertEqual(status, 3, output)
        self.assertIn(reason, output)
        self.assertNotIn("0 batch(es)", output)


if __name__ == "__main__":
    unittest.main()
