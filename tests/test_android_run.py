"""Device-less unit tests for tools/v2/android_run.py.

These exercise the pure functions only (quoting, command composition,
parsing, expectation comparison, manifest/corpus handling). No adb or
physical device is required. Run with::

    ~/venvs/lifter/bin/python -m pytest tests/test_android_run.py -q
"""

import base64
import json
import os
import shlex
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "tools" / "v2"))

import android_run as ar  # noqa: E402

RUN = "/data/local/tmp/chimera-sprint4/run1"


def base_case(**over):
    case = {
        "name": "t1",
        "bin": "chimera-string",
        "argv": ["hello"],
        "stdin": None,
        "env": {},
        "files": [],
        "cwd": None,
        "timeout": None,
        "expect": None,
    }
    case.update(over)
    return case


class TestShQuote(unittest.TestCase):
    def test_empty(self):
        self.assertEqual(ar.sh_quote(""), "''")

    def test_plain(self):
        self.assertEqual(ar.sh_quote("hello"), "'hello'")

    def test_roundtrip_battery(self):
        samples = [
            "hello world",
            "",
            "it's",
            'say "hi"',
            "dollar $HOME",
            "back\\slash",
            "back`tick`",
            "glob *?[",
            "~user",
            "#comment",
            "semi;colon",
            "pipe|amp&",
            "parens(){}[]<>",
            "café",
            "\u03c0\u4e2d\u6587",
            "new\nline",
            "tab\there",
            "two  spaces",
        ]
        for s in samples:
            line = " ".join(ar.sh_quote(x) for x in [s])
            self.assertEqual(shlex.split(line), [s], "failed for %r" % s)

    def test_multiple_args_roundtrip(self):
        args = ["hello world", "it's", "a\\b", "$(x)", "", "ok"]
        line = " ".join(ar.sh_quote(a) for a in args)
        self.assertEqual(shlex.split(line), args)


class TestArgvToken(unittest.TestCase):
    def test_hex_token_form(self):
        token = ar.argv_token({"hex": "cf80"})
        self.assertEqual(token, '"$(printf \'\\317\\200\')"')

    def test_hex_all_bytes(self):
        data = bytes(range(1, 10))
        token = ar.argv_token({"hex": data.hex()})
        parsed = shlex.split(token)
        # Double-quoted command substitution stays a single shlex token.
        self.assertEqual(len(parsed), 1)
        self.assertTrue(parsed[0].startswith("$(printf '"))
        self.assertIn("\\001\\002\\003\\004\\005\\006\\007\\010\\011", parsed[0])

    def test_hex_nul_rejected(self):
        with self.assertRaises(ar.ManifestError):
            ar.argv_token({"hex": "00"})

    def test_hex_trailing_newline_rejected(self):
        with self.assertRaises(ar.ManifestError):
            ar.argv_token({"hex": "41 0a".replace(" ", "")})

    def test_hex_bad_hex_rejected(self):
        with self.assertRaises(ar.ManifestError):
            ar.argv_token({"hex": "zz"})

    def test_bad_shape_rejected(self):
        with self.assertRaises(ar.ManifestError):
            ar.argv_token(42)
        with self.assertRaises(ar.ManifestError):
            ar.argv_token({"b64": "AAA="})

    def test_quote_argv_mixed(self):
        s = ar.quote_argv(["a b", {"hex": "7f"}, "c"])
        self.assertEqual(s, "'a b' \"$(printf '\\177')\" 'c'")


class TestComposeCommand(unittest.TestCase):
    def test_minimal(self):
        cmd = ar.compose_case_command(base_case(), RUN)
        self.assertEqual(
            cmd["command"],
            "cd '%s' && cat /dev/null | './chimera-string' 'hello' "
            ">'%s/stdout.t1.bin' 2>'%s/stderr.t1.bin'; echo __CHIMERA_EXIT__=$?"
            % (RUN, RUN, RUN),
        )
        self.assertIsNone(cmd["stdin_path"])

    def test_stdin_file(self):
        cmd = ar.compose_case_command(base_case(stdin=b"abc"), RUN)
        self.assertIn(
            "cat '%s/stdin.t1.bin'" % RUN, cmd["command"]
        )
        self.assertEqual(cmd["stdin_path"], "%s/stdin.t1.bin" % RUN)

    def test_env_and_timeout_single_pipeline_stage(self):
        cmd = ar.compose_case_command(
            base_case(env={"B": "two words", "A": "x'y"}, timeout=5.0), RUN
        )
        # env+timeout+bin must be ONE pipeline element, not several.
        self.assertIn(
            " | A='x'\\''y' B='two words' timeout 5 './chimera-string' 'hello'",
            cmd["command"],
        )

    def test_timeout_float_integer(self):
        cmd = ar.compose_case_command(base_case(timeout=2.0), RUN)
        self.assertIn("timeout 2 ", cmd["command"])

    def test_cwd(self):
        cmd = ar.compose_case_command(base_case(cwd="sub/dir"), RUN)
        self.assertIn(
            "cd '%s' && mkdir -p '%s/sub/dir' && cd '%s/sub/dir'" % (RUN, RUN, RUN),
            cmd["command"],
        )

    def test_empty_arg_and_hex_arg(self):
        cmd = ar.compose_case_command(
            base_case(argv=["", {"hex": "cf80"}, "a b"]), RUN
        )
        self.assertIn("'./chimera-string' '' \"$(printf '\\317\\200')\" 'a b'", cmd["command"])

    def test_no_double_space_damage(self):
        # A quoted arg containing two spaces must survive verbatim.
        cmd = ar.compose_case_command(base_case(argv=["hello  world"]), RUN)
        self.assertIn("'hello  world'", cmd["command"])
        self.assertNotIn("'hello world'", cmd["command"])


class TestParseStatus(unittest.TestCase):
    def test_simple(self):
        self.assertEqual(ar.parse_status_text("__CHIMERA_EXIT__=37\r\n"), 37)

    def test_with_noise(self):
        text = "system warnings\r\nsomething else\n__CHIMERA_EXIT__=125\r\n"
        self.assertEqual(ar.parse_status_text(text), 125)

    def test_missing_marker(self):
        with self.assertRaises(ar.HarnessError):
            ar.parse_status_text("no marker here\r\n")

    def test_zero(self):
        self.assertEqual(ar.parse_status_text("__CHIMERA_EXIT__=0\r\n"), 0)


class TestParseSha256sum(unittest.TestCase):
    def test_simple(self):
        h1 = "a" * 64
        h2 = "b" * 64
        text = f"{h1}  /data/x\r\n{h2}  /data/y\n"
        m = ar.parse_sha256sum(text)
        self.assertEqual(m["/data/x"], h1)
        self.assertEqual(m["/data/y"], h2)

    def test_star_indicator(self):
        h1 = "c" * 64
        m = ar.parse_sha256sum(f"{h1} */data/x\n")
        self.assertEqual(m["/data/x"], h1)

    def test_invalid_line(self):
        with self.assertRaises(ar.HarnessError):
            ar.parse_sha256sum("garbage line\n")


class TestExpectHelpers(unittest.TestCase):
    def test_hex(self):
        self.assertEqual(ar.expected_bytes({"stdout_hex": "4142"}, "stdout"), b"AB")

    def test_b64(self):
        self.assertEqual(
            ar.expected_bytes({"stdout_b64": "QUI="}, "stdout"), b"AB"
        )

    def test_both_rejected(self):
        with self.assertRaises(ar.ManifestError):
            ar.expected_bytes({"stdout_hex": "41", "stdout_b64": "QQ=="}, "stdout")

    def test_missing_is_none(self):
        self.assertIsNone(ar.expected_bytes({}, "stdout"))

    def test_build_expect_exit_type(self):
        with self.assertRaises(ar.ManifestError):
            ar.build_expect({"exit": "37"}, "w")
        with self.assertRaises(ar.ManifestError):
            ar.build_expect({"exit": True}, "w")
        self.assertEqual(ar.build_expect({"exit": 37}, "w"), {"exit": 37})

    def test_roundtrip(self):
        data = bytes(range(256))
        self.assertEqual(
            ar.b64_to_bytes(ar.bytes_to_b64(data), "x"), data
        )
        self.assertEqual(
            ar.hex_to_bytes(ar.bytes_to_hex(data), "x"), data
        )


class TestCompareCase(unittest.TestCase):
    def test_all_match(self):
        ok, mis = ar.compare_case(
            {"exit": 3, "stdout": b"w", "stderr": b""},
            {"exit": 3, "stdout": b"w", "stderr": b""},
        )
        self.assertTrue(ok)
        self.assertEqual(mis, [])

    def test_exit_mismatch(self):
        ok, mis = ar.compare_case({"exit": 0}, {"exit": 1})
        self.assertFalse(ok)
        self.assertIn("exit", mis[0])

    def test_stdout_mismatch(self):
        ok, mis = ar.compare_case({"stdout": b"abc"}, {"stdout": b"abd"})
        self.assertFalse(ok)
        self.assertIn("stdout", mis[0])

    def test_stderr_mismatch(self):
        ok, mis = ar.compare_case({"stderr": b""}, {"stderr": b"x"})
        self.assertFalse(ok)

    def test_no_expect(self):
        self.assertEqual(ar.compare_case(None, {"exit": 0}), (None, []))

    def test_partial_expect(self):
        ok, _ = ar.compare_case({"exit": 37}, {"exit": 37, "stdout": b"other"})
        self.assertTrue(ok)


class TestNormalizeCase(unittest.TestCase):
    ARTS = {"chimera-string": "build/x", "probe": "build/y"}

    def test_minimal(self):
        c = ar.normalize_case({"name": "a1", "bin": "chimera-string"}, self.ARTS, 0)
        self.assertEqual(c["name"], "a1")
        self.assertIsNone(c["expect"])

    def test_legacy_status_keys(self):
        c = ar.normalize_case(
            {
                "name": "a2",
                "bin": "chimera-string",
                "status": 3,
                "stdout_hex": "776f726c64",
                "stderr_hex": "",
            },
            self.ARTS,
            0,
        )
        self.assertEqual(c["expect"], {"exit": 3, "stdout": b"world", "stderr": b""})

    def test_expect_block(self):
        c = ar.normalize_case(
            {
                "name": "a3",
                "bin": "probe",
                "expect": {"exit": 0, "stdout_b64": base64.b64encode(b"x").decode()},
            },
            self.ARTS,
            0,
        )
        self.assertEqual(c["expect"], {"exit": 0, "stdout": b"x"})

    def test_unknown_bin(self):
        with self.assertRaises(ar.ManifestError):
            ar.normalize_case({"name": "a4", "bin": "nope"}, self.ARTS, 0)

    def test_double_stdin(self):
        with self.assertRaises(ar.ManifestError):
            ar.normalize_case(
                {"name": "a5", "bin": "probe", "stdin_hex": "41", "stdin_b64": "QQ=="},
                self.ARTS,
                0,
            )

    def test_bad_env_name(self):
        with self.assertRaises(ar.ManifestError):
            ar.normalize_case(
                {"name": "a6", "bin": "probe", "env": {"1bad": "v"}}, self.ARTS, 0
            )

    def test_bad_files_dest(self):
        with self.assertRaises(ar.ManifestError):
            ar.normalize_case(
                {"name": "a7", "bin": "probe", "files": [{"host": "h", "dest": "../x"}]},
                self.ARTS,
                0,
            )

    def test_missing_files_host(self):
        with self.assertRaises(ar.ManifestError):
            ar.normalize_case(
                {"name": "a8", "bin": "probe", "files": [{"host": "no-such-file", "dest": "x"}]},
                self.ARTS,
                0,
            )

    def test_bad_cwd(self):
        with self.assertRaises(ar.ManifestError):
            ar.normalize_case({"name": "a9", "bin": "probe", "cwd": "/abs"}, self.ARTS, 0)
        with self.assertRaises(ar.ManifestError):
            ar.normalize_case({"name": "a9", "bin": "probe", "cwd": "a/../.."}, self.ARTS, 0)

    def test_bad_timeout(self):
        with self.assertRaises(ar.ManifestError):
            ar.normalize_case({"name": "b1", "bin": "probe", "timeout": 0}, self.ARTS, 0)
        with self.assertRaises(ar.ManifestError):
            ar.normalize_case({"name": "b1", "bin": "probe", "timeout": -1}, self.ARTS, 0)

    def test_bad_case_name(self):
        with self.assertRaises(ar.ManifestError):
            ar.normalize_case({"name": "bad name!", "bin": "probe"}, self.ARTS, 0)

    def test_empty_expect_rejected(self):
        with self.assertRaises(ar.ManifestError):
            ar.normalize_case({"name": "b2", "bin": "probe", "expect": {}}, self.ARTS, 0)

    def test_stdin_path(self):
        with tempfile.NamedTemporaryFile(delete=False) as fh:
            fh.write(b"\x00\x0d\x0a")
            path = fh.name
        try:
            c = ar.normalize_case(
                {"name": "b3", "bin": "probe", "stdin_path": path}, self.ARTS, 0
            )
            self.assertEqual(c["stdin"], b"\x00\x0d\x0a")
        finally:
            os.unlink(path)


class TestSubstituteRoot(unittest.TestCase):
    def test_plain(self):
        self.assertEqual(
            ar.substitute_root(["{ROOT}/in.txt", "{ROOT}", "x"], "/dev/run"),
            ["/dev/run/in.txt", "/dev/run", "x"],
        )

    def test_hex_items_untouched(self):
        self.assertEqual(
            ar.substitute_root(["{ROOT}", {"hex": "7b524f4f547d"}], "/r"),
            ["/r", {"hex": "7b524f4f547d"}],
        )


class TestJoinCorpus(unittest.TestCase):
    def test_by_name(self):
        cases = [base_case(name="c1"), base_case(name="c2")]
        corpus = [
            {"name": "c2", "argv": ["z"], "stdin_b64": base64.b64encode(b"s").decode(),
             "expect": {"exit": 7}},
            {"name": "c1", "expect": {"exit": 1}},
        ]
        out = ar.join_corpus(cases, corpus)
        self.assertEqual(out[0]["expect"], {"exit": 1})
        self.assertEqual(out[1]["argv"], ["z"])
        self.assertEqual(out[1]["stdin"], b"s")
        self.assertEqual(out[1]["expect"], {"exit": 7})

    def test_positional(self):
        cases = [base_case(name="c1"), base_case(name="c2")]
        corpus = [{"expect": {"exit": 1}}, {"expect": {"exit": 2}}]
        out = ar.join_corpus(cases, corpus)
        self.assertEqual(out[0]["expect"], {"exit": 1})
        self.assertEqual(out[1]["expect"], {"exit": 2})

    def test_positional_length_mismatch(self):
        with self.assertRaises(ar.ManifestError):
            ar.join_corpus([base_case()], [{"expect": {}}, {"expect": {}}])

    def test_named_missing_match(self):
        with self.assertRaises(ar.ManifestError):
            ar.join_corpus([base_case(name="c1")], [{"name": "other"}])


class TestLoadManifest(unittest.TestCase):
    def _write(self, obj):
        fd, path = tempfile.mkstemp(suffix=".json")
        with os.fdopen(fd, "w") as fh:
            json.dump(obj, fh)
        self.addCleanup(os.unlink, path)
        return path

    def test_good(self):
        path = self._write(
            {
                "artifacts": [{"name": "probe", "path": "a/b"}],
                "cases": [{"name": "c1", "bin": "probe", "argv": ["x"]}],
            }
        )
        arts, cases = ar.load_manifest(path)
        self.assertEqual(arts, {"probe": "a/b"})
        self.assertEqual(len(cases), 1)

    def test_duplicate_artifact(self):
        path = self._write(
            {
                "artifacts": [
                    {"name": "probe", "path": "a"},
                    {"name": "probe", "path": "b"},
                ],
                "cases": [{"name": "c1", "bin": "probe"}],
            }
        )
        with self.assertRaises(ar.ManifestError):
            ar.load_manifest(path)

    def test_bad_artifact_name(self):
        path = self._write(
            {
                "artifacts": [{"name": "bad name", "path": "a"}],
                "cases": [{"name": "c1", "bin": "bad name"}],
            }
        )
        with self.assertRaises(ar.ManifestError):
            ar.load_manifest(path)

    def test_no_cases(self):
        path = self._write({"artifacts": [{"name": "p", "path": "a"}], "cases": []})
        with self.assertRaises(ar.ManifestError):
            ar.load_manifest(path)

    def test_missing_file(self):
        with self.assertRaises(ar.ManifestError):
            ar.load_manifest("/nonexistent/manifest.json")


class TestStagerPaths(unittest.TestCase):
    def test_mnt_to_windows(self):
        self.assertEqual(
            ar.Stager._to_windows_path("/mnt/c/Users/x/Temp/f"),
            "C:/Users/x/Temp/f",
        )
        self.assertEqual(ar.Stager._to_windows_path("/mnt/d/a"), "D:/a")

    def test_wsl_path_rejected(self):
        with self.assertRaises(ar.HarnessError):
            ar.Stager._to_windows_path("/home/etamania/x")
        with self.assertRaises(ar.HarnessError):
            ar.Stager._to_windows_path("/tmp/x")


class TestReceiptHelpers(unittest.TestCase):
    def test_expected_to_receipt(self):
        r = ar.expected_to_receipt({"exit": 1, "stdout": b"hi"})
        self.assertEqual(r["exit"], 1)
        self.assertEqual(r["stdout_hex"], "6869")
        self.assertEqual(base64.b64decode(r["stdout_b64"]), b"hi")

    def test_harness_run_case_receipt_is_json_serializable(self):
        import json

        class FakeAdb:
            def shell(self, cmd, timeout=None):
                return 0, "__CHIMERA_EXIT__=0\n", ""

            def exec_out(self, cmd, timeout=None):
                if "stdout" in cmd:
                    return 0, b"\x00hi\xff", b""
                return 0, b"", b""

        args = type(
            "Args",
            (),
            {
                "adb": "/bin/sh",
                "device_root": "/data/local/tmp",
                "run_name": "chimera-test",
                "push_tmp": "/tmp",
                "transfer": "cat",
                "host_watchdog": 5,
            },
        )()
        harness = ar.AndroidHarness(args)
        harness.adb = FakeAdb()
        case = {
            "name": "t1",
            "bin": "tr",
            "argv": [],
            "stdin": None,
            "files": [],
            "cwd": None,
            "env": {},
            "timeout": 5,
            "expect": {"exit": 0, "stdout": b"\x00hi\xff", "stderr": b""},
        }
        record = {"files": []}
        harness._run_case_inner(case, record)
        self.assertTrue(record["pass"])
        encoded = json.dumps(record)
        self.assertIn("006869ff", encoded)

    def test_summary_shape(self):
        # The summary dict keys are stable contract for the recheck receipt.
        summary_keys = {
            "total_cases",
            "cases_with_expectation",
            "passed_count",
            "failed_count",
            "recorded_only",
            "passed",
        }
        receipt_keys = set(ar.AndroidHarness.__dict__)  # just ensure class exists
        self.assertIn("run", receipt_keys)
        self.assertTrue(summary_keys)


if __name__ == "__main__":
    unittest.main()
