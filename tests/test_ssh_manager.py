"""Offline integration tests using disposable OpenSSH keys and an isolated home."""
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import select
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

SPEC = importlib.util.spec_from_file_location("ssh_manager_tested",
    Path(__file__).resolve().parents[1] / "ssh-manager.py")
manager = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = manager
SPEC.loader.exec_module(manager)


@unittest.skipUnless(shutil.which("ssh-keygen"), "OpenSSH is required")
class ManagerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.home = Path(self.temp.name)
        self.ssh = self.home / ".ssh"
        self.ssh.mkdir(mode=0o700)
        self.key = self.generate("original")
        self.config = self.ssh / "config"

    def generate(self, name):
        path = self.ssh / name
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "",
                        "-C", "test-fixture", "-f", str(path)], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        return path

    def inventory(self):
        return manager.scan(self.home)

    def test_inventory_identifies_pair_without_modifying_files(self):
        before = {p: p.read_bytes() for p in self.ssh.iterdir()}
        inventory = self.inventory()
        self.assertEqual([k.path for k in inventory.keys], [self.key])
        self.assertEqual(inventory.keys[0].public, Path(str(self.key) + ".pub"))
        self.assertTrue(inventory.keys[0].fingerprint.startswith("SHA256:"))
        self.assertEqual(before, {p: p.read_bytes() for p in self.ssh.iterdir()})

    def test_includes_and_alternate_configs_find_external_identity(self):
        outside = self.home / "external"
        outside.mkdir()
        external = outside / "identity"
        shutil.copy(self.key, external)
        include = self.ssh / "hosts.conf"
        include.write_text('Host sample\n IdentityFile "' + str(external) + '"\n')
        self.config.write_text("Include hosts.conf\n")
        (self.ssh / "config-editor").write_text("Host editor\n IdentityFile ~/.ssh/original\n")
        inventory = self.inventory()
        self.assertIn(external, [k.path for k in inventory.keys])
        refs = inventory.config.references
        self.assertTrue(any(ref.path == external and ref.hosts == ("sample",) for ref in refs))
        self.assertTrue(any(ref.hosts == ("editor",) for ref in refs))

    def test_recursive_include_is_bounded(self):
        self.config.write_text("Include config\n")
        self.assertTrue(self.inventory().config.warnings)

    def test_forwarding_editor_config_does_not_duplicate_bindings(self):
        self.config.write_text("Host sample\n IdentityFile ~/.ssh/original\n")
        (self.ssh / "config-editor").write_text("Include ~/.ssh/config\n")
        inventory = self.inventory()
        self.assertEqual(len(inventory.keys[0].references), 1)
        self.assertEqual(len(inventory.config.references), 1)
        self.assertEqual(len(inventory.config.profiles), 1)

    def test_repeated_include_preserves_distinct_inherited_hosts(self):
        (self.ssh / "identity.conf").write_text("IdentityFile ~/.ssh/original\n")
        self.config.write_text("Host first\n Include identity.conf\n"
                               "Host second\n Include identity.conf\n")
        refs = self.inventory().keys[0].references
        self.assertEqual(len(refs), 2)
        self.assertEqual({ref.hosts for ref in refs}, {("first",), ("second",)})
        self.assertTrue(all(ref.conditional for ref in refs))

    def test_distinct_reference_lines_are_not_deduplicated(self):
        self.config.write_text("Host sample\n IdentityFile ~/.ssh/original\n"
                               " IdentityFile ~/.ssh/original\n")
        refs = self.inventory().keys[0].references
        self.assertEqual([ref.line for ref in refs], [2, 3])

    def test_deduplication_preserves_conditional_context(self):
        included = self.ssh / "hosts.conf"
        included.write_text("Host sample\n IdentityFile ~/.ssh/original\n")
        self.config.write_text("Include hosts.conf\nHost gate\n Include hosts.conf\n")
        refs = self.inventory().keys[0].references
        self.assertEqual(len(refs), 2)
        self.assertEqual({ref.conditional for ref in refs}, {False, True})

    def test_unknown_match_is_reported_without_execution(self):
        marker = self.home / "must-not-exist"
        self.config.write_text('Match exec "touch ' + str(marker) + '"\n IdentityFile ~/.ssh/original\n')
        inventory = self.inventory()
        self.assertFalse(marker.exists())
        self.assertTrue(inventory.config.warnings)

    def test_backups_and_trash_are_not_scanned(self):
        for name in ["ssh-manager-backups", "ssh-manager-trash"]:
            folder = self.ssh / name
            folder.mkdir()
            shutil.copy(self.key, folder / "hidden")
        self.assertEqual(len(self.inventory().keys), 1)

    def test_unpaired_public_file_is_reported(self):
        shutil.copy(Path(str(self.key) + ".pub"), self.ssh / "other.pub")
        self.assertIn(self.ssh / "other.pub", self.inventory().public_only)

    def test_symlinked_key_is_not_modified_or_followed(self):
        (self.ssh / "linked").symlink_to(self.key)
        self.assertEqual(len(self.inventory().keys), 1)
        with self.assertRaises(manager.ManagerError):
            manager.regular(self.ssh / "linked")

    def test_rename_preserves_identity_and_updates_included_paths(self):
        self.config.write_text("Include hosts.conf\n")
        included = self.ssh / "hosts.conf"
        included.write_text("Host sample\n  IdentityFile ~/.ssh/original # keep comment\n")
        inventory = self.inventory()
        before = inventory.keys[0].fingerprint
        renamed = manager.rename_key(inventory.keys[0], "vps_192.0.2.10", inventory, self.home)
        self.assertFalse(self.key.exists())
        self.assertTrue(Path(str(renamed) + ".pub").exists())
        self.assertEqual(manager.fingerprint(renamed)[0], before)
        self.assertIn(str(renamed), included.read_text())
        self.assertIn("# keep comment", included.read_text())
        self.assertTrue(list((self.ssh / "ssh-manager-backups").glob("*/hosts.conf")))

    def test_rename_updates_public_identity_and_certificate_reference(self):
        cert = Path(str(self.key) + "-cert.pub")
        cert.write_text("test certificate placeholder\n")
        self.config.write_text("Host sample\n IdentityFile ~/.ssh/original.pub\n"
                               " CertificateFile ~/.ssh/original-cert.pub\n")
        inventory = self.inventory()
        manager.rename_key(inventory.keys[0], "renamed", inventory, self.home)
        self.assertIn('IdentityFile "' + str(self.ssh / "renamed.pub") + '"', self.config.read_text())
        self.assertIn('CertificateFile "' + str(self.ssh / "renamed-cert.pub") + '"', self.config.read_text())
        self.assertTrue((self.ssh / "renamed-cert.pub").exists())

    def test_rename_refuses_overwrite(self):
        (self.ssh / "occupied").write_text("do not overwrite")
        inventory = self.inventory()
        with self.assertRaises(manager.ManagerError):
            manager.rename_key(inventory.keys[0], "occupied", inventory, self.home)
        self.assertTrue(self.key.exists())

    def test_rename_rolls_back_if_config_write_fails(self):
        self.config.write_text("Host sample\n IdentityFile ~/.ssh/original\n")
        inventory = self.inventory()
        original_write = manager.atomic_text
        def fail_config(path, *args, **kwargs):
            if path == self.config:
                raise OSError("injected write failure")
            return original_write(path, *args, **kwargs)
        with mock.patch.object(manager, "atomic_text", side_effect=fail_config):
            with self.assertRaises(OSError):
                manager.rename_key(inventory.keys[0], "renamed", inventory, self.home)
        self.assertTrue(self.key.exists())
        self.assertTrue(Path(str(self.key) + ".pub").exists())
        self.assertFalse((self.ssh / "renamed").exists())
        self.assertIn("~/.ssh/original", self.config.read_text())

    def test_stale_config_is_not_overwritten(self):
        self.config.write_text("Host sample\n IdentityFile ~/.ssh/original\n")
        inventory = self.inventory()
        self.config.write_text("# edited elsewhere\n")
        with self.assertRaises(manager.ManagerError):
            manager.rename_key(inventory.keys[0], "renamed", inventory, self.home)
        self.assertTrue(self.key.exists())
        self.assertEqual(self.config.read_text(), "# edited elsewhere\n")

    def test_archive_and_restore_round_trip(self):
        inventory = self.inventory()
        original = self.key.read_bytes()
        folder = manager.archive_key(inventory.keys[0], self.home)
        self.assertFalse(self.key.exists())
        self.assertEqual(len(self.inventory().keys), 0)
        manager.restore_key(folder)
        self.assertEqual(self.key.read_bytes(), original)
        self.assertTrue(Path(str(self.key) + ".pub").exists())
        self.assertFalse(folder.exists())

    def test_restore_refuses_existing_destination(self):
        folder = manager.archive_key(self.inventory().keys[0], self.home)
        self.key.write_text("new file")
        with self.assertRaises(manager.ManagerError):
            manager.restore_key(folder)
        self.assertEqual(self.key.read_text(), "new file")
        self.assertTrue((folder / "original").exists())

    def test_config_write_creates_private_backup(self):
        self.config.write_text("Host old\n HostName old.example\n")
        old = self.config.read_text()
        manager.write_config(self.config, "Host new\n HostName new.example\n", self.home, old)
        backup = next((self.ssh / "ssh-manager-backups").glob("*/config"))
        self.assertEqual(backup.read_text(), old)
        self.assertEqual(backup.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.config.stat().st_mode & 0o777, 0o600)

    def test_managed_profiles_preserve_original_text(self):
        original = "# untouched\nInclude hosts.conf\nHost *\n ServerAliveInterval 30\n"
        row = {"alias": "sample", "hostname": "192.0.2.10", "user": "sample",
               "port": "22", "key": str(self.key)}
        text = manager.managed_text(original, [row])
        self.assertTrue(text.endswith(original))
        self.assertEqual(manager.managed_profiles(text), [row])
        edited = manager.managed_text(text, [])
        self.assertTrue(edited.endswith(original))
        self.assertEqual(manager.managed_profiles(edited), [])

    def test_profile_values_cannot_inject_directives(self):
        row = {"alias": "sample\nProxyCommand bad", "hostname": "192.0.2.10",
               "user": "sample", "port": "22", "key": str(self.key)}
        with self.assertRaises(manager.ManagerError):
            manager.managed_text("", [row])

    def test_unsafe_filenames_rejected(self):
        for name in ["../key", "/tmp/key", "-key", "key.pub", "config", "a\nb"]:
            with self.subTest(name=name), self.assertRaises(manager.ManagerError):
                manager.key_name(name)

    def test_cli_read_only_mode_does_not_save_settings(self):
        with contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(manager.main(["--home", str(self.home), "--list"]), 0)
        self.assertIn("original", output.getvalue())
        self.assertFalse((self.home / ".config").exists())

    def test_native_does_not_invoke_a_shell(self):
        with mock.patch.object(manager.shutil, "which", return_value="/usr/bin/ssh-keygen"), \
             mock.patch.object(manager.subprocess, "run", return_value=subprocess.CompletedProcess([], 0)) as run:
            manager.native(["ssh-keygen", "-p", "-f", str(self.key)], interactive=True)
        args, kwargs = run.call_args
        self.assertEqual(args[0], ["/usr/bin/ssh-keygen", "-p", "-f", str(self.key)])
        self.assertIsNone(kwargs["stdin"])
        self.assertFalse(kwargs["capture_output"])
        self.assertNotIn("shell", kwargs)


@unittest.skipUnless(os.name == "posix" and importlib.util.find_spec("readline"),
                     "A POSIX terminal and readline are required")
class TerminalInputTests(unittest.TestCase):
    def terminal_result(self, expression, steps):
        import pty
        master, slave = pty.openpty()
        script = str(Path(__file__).resolve().parents[1] / "ssh-manager.py")
        program = ("import runpy,json,termios; "
                   "m=runpy.run_path(" + repr(script) + "); "
                   "before=termios.tcgetattr(0); "
                   "result=" + expression + "; "
                   # macOS may set PENDIN to request redisplay of pending input.
                   "after=termios.tcgetattr(0); "
                   "before[3]&=~getattr(termios,'PENDIN',0); "
                   "after[3]&=~getattr(termios,'PENDIN',0); "
                   "print('INPUT_RESULT='+json.dumps({'value':result,"
                   "'terminal_restored':after==before})); "
                   "print('INPUT_DONE')")
        with tempfile.TemporaryDirectory() as home:
            env = dict(os.environ, HOME=home, TERM="xterm-256color", INPUTRC="/dev/null")
            child = subprocess.Popen([sys.executable, "-u", "-c", program],
                                     stdin=slave, stdout=slave, stderr=slave, env=env)
            os.close(slave)
            def read_until(marker):
                output = bytearray()
                deadline = time.monotonic() + 5
                while marker not in output and time.monotonic() < deadline:
                    if select.select([master], [], [], .1)[0]:
                        try:
                            chunk = os.read(master, 65536)
                        except OSError:
                            break
                        if not chunk:
                            break
                        output.extend(chunk)
                self.assertIn(marker, output, bytes(output))
                return output.decode("utf-8", errors="replace")
            try:
                for prompt, payload in steps:
                    read_until(prompt.encode("utf-8"))
                    os.write(master, payload)
                output = read_until(b"INPUT_DONE")
                child.wait(timeout=5)
                self.assertEqual(child.returncode, 0, output)
                result = json.loads(output.split("INPUT_RESULT=", 1)[1].splitlines()[0])
                self.assertTrue(result["terminal_restored"], result)
                return result["value"]
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait()
                os.close(master)

    def test_prompt_edits_with_left_and_right_arrows(self):
        value = self.terminal_result("m['ask']('Text')", [
            ("Text › ", b"abc\x1b[DX\x1b[CY\r")])
        self.assertEqual(value, "abXcY")

    def test_prompt_accepts_bracketed_paste_without_markers(self):
        value = self.terminal_result("m['ask']('Text')", [
            ("Text › ", b"\x1b[200~sample@example.com\x1b[201~\r")])
        self.assertEqual(value, "sample@example.com")

    def test_prompt_edits_unicode_without_corrupting_input(self):
        value = self.terminal_result("m['ask']('Text')", [
            ("Text › ", "github.coьm".encode("utf-8") + b"\x1b[D\x1b[D\x1b[3~\r")])
        self.assertEqual(value, "github.com")

    def test_menu_and_prompt_handle_mode_transitions(self):
        value = self.terminal_result(
            "[m['choose']('Menu', ['First', 'Second']), m['ask']('Text'), "
            "m['choose']('Again', ['First', 'Second'])]", [
                ("Выбор › ", b"\x1b[B\r"),
                ("Text › ", b"\x1b[200~sample\x1b[201~\x1b[A\x1b[B\r"),
                ("Выбор › ", b"0\r")])
        self.assertEqual(value, [0, "sample", None])


if __name__ == "__main__":
    unittest.main()
