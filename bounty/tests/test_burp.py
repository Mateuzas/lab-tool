"""`host/bounty burp` (BE-54): the MCP extension, Burp's updater, a leftover Burp Browser. Nothing is launched."""

import contextlib
import io
import json
import os
import subprocess
import tempfile
import unittest
from unittest import mock

from bounty import cli
from bounty.util import BountyError

APP = cli.BURP_APP + "/Contents/"
MAIN = APP + "MacOS/JavaApplicationStub --user-config-file=/x.json"
BROWSER = APP + "Resources/app/burpbrowser/1.2/Burp Browser.app/Contents/MacOS/Burp Browser --type=x"
UPDATER = APP + "Resources/app/.install4j/bgupdater.app/Contents/MacOS/JavaApplicationStub"


class Burp(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.ws = os.path.join(t.name, "ws")
        os.makedirs(self.ws)
        self.jar = os.path.join(t.name, ".BurpSuite", "bapps", "abc", "burp-mcp-all.jar")
        self.home = t.name

    def launch(self, procs=(), jar=True, mcp=False):
        """-> (the `open` command or None, the note)."""
        if jar:
            os.makedirs(os.path.dirname(self.jar), exist_ok=True)
            open(self.jar, "w").close()
        opened = []

        def run(cmd, **kw):
            if cmd[0] == "/usr/bin/open":
                opened.append(cmd)
            return subprocess.CompletedProcess(cmd, 0, stdout="\n".join(("/sbin/launchd",) + tuple(procs)))
        err = io.StringIO()
        with mock.patch.dict(os.environ, {"HOME": self.home}), mock.patch("subprocess.run", run), \
                mock.patch("os.path.isdir", return_value=True), \
                mock.patch("socket.create_connection", side_effect=None if mcp else OSError), \
                contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            try:
                cli.cmd_burp(None, self.ws)
            except BountyError as e:
                return (opened or [None])[0], e.message
        return opened[0], err.getvalue()

    def test_extension_passed_in_its_own_file(self):
        cmd, note = self.launch()
        files = [a.split("=", 1)[1] for a in cmd if a.startswith("--user-config-file=")]
        self.assertEqual(len(files), 2)
        with open(files[0]) as f:
            ext = json.load(f)["user_options"]["extender"]["extensions"]
        self.assertEqual([(e["extension_file"], e["extension_type"], e["loaded"]) for e in ext], [(self.jar, "java", True)])
        self.assertTrue(files[1].endswith("host/burp/bounty-user-options.json"))   # the guard's proxy: own file, last
        self.assertTrue(any(a.endswith("host/burp/bounty-project-options.json") for a in cmd))
        self.assertEqual(note, "")

    def test_no_jar_says_so_and_still_starts(self):
        cmd, note = self.launch(jar=False)
        self.assertEqual(sum(a.startswith("--user-config-file=") for a in cmd), 1)
        self.assertIn("MCP Server", note)

    def test_already_open(self):
        _, note = self.launch([MAIN, BROWSER], mcp=True)
        self.assertIn("already open", note)
        self.assertNotIn("MCP", note)
        self.assertNotIn("Burp Browser", note)
        _, note = self.launch([MAIN])
        self.assertIn("MCP extension isn't loaded", note)
        self.assertEqual(note.count("\n"), 1)   # the app shows one line

    def test_updater_running_starts_nothing(self):
        for procs in ([UPDATER], [MAIN, UPDATER], ["/private/tmp/x/java -Dinstall4j.singleBundleAutoUpdater=true"]):
            cmd, note = self.launch(procs)
            self.assertIsNone(cmd)
            self.assertIn("updating", note)
        cmd, note = self.launch(["/bin/zsh -c grep bgupdater.app/ singleBundleAutoUpdater " + BROWSER])   # only mentions them
        self.assertIsNotNone(cmd)
        self.assertEqual(note, "")

    def test_leftover_browser_named(self):
        cmd, note = self.launch([BROWSER])
        self.assertIsNotNone(cmd)
        self.assertIn("Burp Browser", note)
        self.assertNotIn("already open", note)


if __name__ == "__main__":
    unittest.main()
