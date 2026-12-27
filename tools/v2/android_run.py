#!/usr/bin/env python3
"""Chimera sprint-4 physical-Android verification harness.

Runs a manifest of CLI cases on a physical Android device over adb (from WSL;
the default adb is the Windows scrcpy adb.exe invoked through interop) and
emits a byte-exact receipt JSON in the spirit of
``evidence/v2/sprint4/android-s3.json``.

Guarantees
----------
* Artifacts are pushed into a fresh per-run device directory
  (``<device-root>/<run-name>``) and their SHA-256 is recomputed ON DEVICE
  (``sha256sum``) and compared against the host-computed hash. A mismatch
  aborts the run before any case executes.
* stdin bytes are pushed as a file and fed as a PIPE
  (``cat <stdin>.bin | ./bin ...``), so the guest never sees a regular file
  or a PTY as its stdin. Cases without stdin get ``cat /dev/null |``.
* The guest's stdout/stderr are redirected to separate on-device files and
  fetched back with ``adb exec-out cat`` (raw transport: no PTY, no CRLF
  translation). Byte-exactness is proven by the io-probe check documented in
  docs/v2/sprint4/ANDROID-HARNESS.md (0x00 / 0xFF / lone 0x0D / 0x0A round
  trip).
* Exit status is captured from the device shell itself via
  ``echo __CHIMERA_EXIT__=$?`` after the redirected command, independent of
  whether the adb client propagates device exit codes.
* argv is safely single-quoted for the device shell (POSIX sh). Raw
  byte-valued arguments can be passed as ``{"hex": "<hex>"}`` items; those
  are materialized on-device via ``"$(printf '\\ooo...')"`` so no non-ASCII
  byte ever travels through the host adb client (which may be a Windows exe
  with an ANSI codepage). Limitations: ``{"hex"}`` arguments cannot end in
  0x0A (command substitution strips trailing newlines), and no argv element
  can contain NUL (execve limitation).

Typical use (from the repo root inside WSL)::

    ~/venvs/lifter/bin/python tools/v2/android_run.py \
        --manifest cases.json --out receipt.json [--keep] \
        [--expect-from corpus.json] [--serial ZD2224M2ZX]

See docs/v2/sprint4/ANDROID-HARNESS.md for the manifest schema and
limitations.
"""

import argparse
import base64
import binascii
import glob
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone

DEFAULT_ADB = (
    "/mnt/c/Users/Ketamania/AppData/Local/Microsoft/WinGet/Packages/"
    "Genymobile.scrcpy_Microsoft.Winget.Source_8wekyb3d8bbwe/"
    "scrcpy-win64-v5.0.1/adb.exe"
)
DEFAULT_DEVICE_ROOT = "/data/local/tmp/chimera-sprint4"
STATUS_MARKER = "__CHIMERA_EXIT__"
STATUS_RE = re.compile(STATUS_MARKER + r"=(-?\d+)")
CASE_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")
ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
SHA256_RE = re.compile(r"^([0-9a-fA-F]{64})\s+[ *](.+?)\r?$")


class HarnessError(Exception):
    """Setup or protocol error that prevents a case from running."""


class ManifestError(HarnessError):
    """Invalid manifest / corpus input."""


# --------------------------------------------------------------------------
# Pure helpers (unit-tested without a device)
# --------------------------------------------------------------------------


def sh_quote(s: str) -> str:
    """POSIX-shell single-quote a string (safe for Android's /system/bin/sh).

    Args are embedded verbatim inside single quotes; a literal single quote
    becomes the classic ``'\\''`` escape. Empty strings become ``''``.
    """
    return "'" + s.replace("'", "'\\''") + "'"


def _printf_octal(data: bytes) -> str:
    """Escape bytes as three-digit printf octal escapes, e.g. ``\\317\\200``."""
    return "".join("\\%03o" % b for b in data)


def argv_token(item) -> str:
    """Render one argv item as a device-shell token.

    Plain strings are single-quoted. ``{"hex": "<hex>"}`` items are
    materialized on-device with ``"$(printf '\\ooo...')"`` inside double
    quotes, so arbitrary (non-NUL, not newline-terminated) bytes reach the
    guest without traversing the host adb client's codepage.
    """
    if isinstance(item, str):
        return sh_quote(item)
    if isinstance(item, dict) and set(item) == {"hex"}:
        try:
            data = bytes.fromhex(item["hex"])
        except (ValueError, TypeError) as exc:
            raise ManifestError("bad hex argv item %r: %s" % (item, exc))
        if b"\x00" in data:
            raise ManifestError("NUL byte cannot be passed in argv via the shell")
        if data.endswith(b"\n"):
            raise ManifestError(
                "argv hex item ending in 0x0A is unsupported "
                "(command substitution strips trailing newlines)"
            )
        return '"$(printf \'%s\')"' % _printf_octal(data)
    raise ManifestError("argv items must be strings or {'hex': ...}, got %r" % (item,))


def quote_argv(items) -> str:
    """Join argv items into the device-shell argument string."""
    return " ".join(argv_token(item) for item in items)


def hex_to_bytes(value: str, what: str) -> bytes:
    try:
        return bytes.fromhex(value)
    except (ValueError, TypeError) as exc:
        raise ManifestError("bad hex for %s: %s" % (what, exc))


def b64_to_bytes(value: str, what: str) -> bytes:
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError, TypeError) as exc:
        raise ManifestError("bad base64 for %s: %s" % (what, exc))


def bytes_to_hex(data: bytes) -> str:
    return data.hex()


def bytes_to_b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def expected_bytes(container: dict, stream: str):
    """Extract expected ``stdout``/``stderr`` bytes from a dict.

    Accepts ``<stream>_hex`` or ``<stream>_b64`` (exactly one). Returns None
    when neither key is present.
    """
    hexk, b64k = stream + "_hex", stream + "_b64"
    has_hex, has_b64 = hexk in container, b64k in container
    if has_hex and has_b64:
        raise ManifestError("expected %s given as both hex and b64" % stream)
    if has_hex:
        return hex_to_bytes(container[hexk], stream)
    if has_b64:
        return b64_to_bytes(container[b64k], stream)
    return None


def parse_status_text(text: str) -> int:
    """Parse the ``__CHIMERA_EXIT__=<n>`` marker out of adb shell output."""
    matches = STATUS_RE.findall(text)
    if not matches:
        raise HarnessError(
            "no %s marker in device output (last 400 chars): %r"
            % (STATUS_MARKER, text[-400:])
        )
    return int(matches[-1])


def parse_sha256sum(text: str) -> dict:
    """Parse ``sha256sum`` output into {path: hash} (lower-case hex)."""
    out = {}
    for line in text.splitlines():
        line = line.strip("\r")
        if not line:
            continue
        m = SHA256_RE.match(line)
        if not m:
            raise HarnessError("unparseable sha256sum line: %r" % line)
        out[m.group(2).strip()] = m.group(1).lower()
    return out


def substitute_root(argv, run_dir: str):
    """Replace ``{ROOT}`` in plain-string argv items with the device run dir."""
    out = []
    for item in argv:
        if isinstance(item, str):
            out.append(item.replace("{ROOT}", run_dir))
        else:
            out.append(item)
    return out


def compare_case(expected, actual: dict):
    """Compare expectation against actual case output.

    ``expected`` is None (record-only) or a dict with any of ``exit``,
    ``stdout`` (bytes), ``stderr`` (bytes). ``actual`` has ``exit`` (int or
    None), ``stdout`` / ``stderr`` bytes. Returns (pass_bool_or_None,
    mismatches_list).
    """
    if expected is None:
        return None, []
    mismatches = []
    if "exit" in expected and expected["exit"] is not None:
        if actual.get("exit") != int(expected["exit"]):
            mismatches.append(
                "exit: expected %r, actual %r" % (expected["exit"], actual.get("exit"))
            )
    for stream in ("stdout", "stderr"):
        if stream in expected and expected[stream] is not None:
            exp = expected[stream] or b""
            act = actual.get(stream) or b""
            if exp != act:
                mismatches.append(
                    "%s: expected %d bytes (%s...), actual %d bytes (%s...)"
                    % (stream, len(exp), bytes_to_hex(exp)[:16], len(act), bytes_to_hex(act)[:16])
                )
    return (len(mismatches) == 0), mismatches


def build_expect(spec: dict, what: str) -> dict:
    """Normalize an ``expect`` block (or legacy top-level keys) to bytes.

    Accepts ``exit`` (int) plus ``stdout_hex``/``stdout_b64`` and
    ``stderr_hex``/``stderr_b64``.
    """
    exp = {}
    if "exit" in spec and spec["exit"] is not None:
        if not isinstance(spec["exit"], int) or isinstance(spec["exit"], bool):
            raise ManifestError("%s: expect.exit must be an integer" % what)
        exp["exit"] = spec["exit"]
    for stream in ("stdout", "stderr"):
        val = expected_bytes(spec, stream)
        if val is not None:
            exp[stream] = val
    return exp


# --------------------------------------------------------------------------
# Manifest / corpus loading
# --------------------------------------------------------------------------


def load_json_file(path: str):
    try:
        with open(path, "rb") as fh:
            return json.loads(fh.read().decode("utf-8"))
    except (OSError, ValueError) as exc:
        raise ManifestError("cannot load %s: %s" % (path, exc))


def normalize_case(raw: dict, artifacts, index: int) -> dict:
    """Validate one manifest case and decode its stdin bytes."""
    where = "cases[%d]" % index
    name = raw.get("name")
    if not isinstance(name, str) or not CASE_NAME_RE.match(name):
        raise ManifestError("%s: invalid or missing name %r" % (where, name))
    where = "case %r" % name

    bin_name = raw.get("bin")
    if not isinstance(bin_name, str) or not bin_name:
        raise ManifestError("%s: missing 'bin'" % where)
    if bin_name not in artifacts:
        raise ManifestError("%s: bin %r is not a declared artifact" % (where, bin_name))

    argv = raw.get("argv", [])
    if not isinstance(argv, list):
        raise ManifestError("%s: argv must be a list" % where)
    for item in argv:  # validates shape/hex early
        argv_token(item)

    stdin_keys = [k for k in ("stdin_hex", "stdin_b64", "stdin_path") if k in raw]
    if len(stdin_keys) > 1:
        raise ManifestError("%s: at most one of %s" % (where, stdin_keys))
    stdin = None
    if "stdin_hex" in raw:
        stdin = hex_to_bytes(raw["stdin_hex"], "%s stdin_hex" % where)
    elif "stdin_b64" in raw:
        stdin = b64_to_bytes(raw["stdin_b64"], "%s stdin_b64" % where)
    elif "stdin_path" in raw:
        try:
            with open(raw["stdin_path"], "rb") as fh:
                stdin = fh.read()
        except OSError as exc:
            raise ManifestError("%s: cannot read stdin_path: %s" % (where, exc))

    env = raw.get("env", {})
    if not isinstance(env, dict):
        raise ManifestError("%s: env must be an object" % where)
    for key, val in env.items():
        if not ENV_NAME_RE.match(key):
            raise ManifestError("%s: invalid env name %r" % (where, key))
        if not isinstance(val, str):
            raise ManifestError("%s: env value for %r must be a string" % (where, key))

    files = raw.get("files", [])
    if not isinstance(files, list):
        raise ManifestError("%s: files must be a list" % where)
    for entry in files:
        if (
            not isinstance(entry, dict)
            or not isinstance(entry.get("host"), str)
            or not isinstance(entry.get("dest"), str)
        ):
            raise ManifestError("%s: files entries need 'host' and 'dest'" % where)
        dest = entry["dest"]
        if dest.startswith("/") or ".." in dest.split("/"):
            raise ManifestError(
                "%s: files dest must stay under the run dir: %r" % (where, dest)
            )
        if not os.path.exists(entry["host"]):
            raise ManifestError("%s: files host %r does not exist" % (where, entry["host"]))

    cwd = raw.get("cwd")
    if cwd is not None:
        if not isinstance(cwd, str) or cwd.startswith("/") or ".." in cwd.split("/"):
            raise ManifestError("%s: cwd must be a relative path under the run dir" % where)

    timeout = raw.get("timeout")
    if timeout is not None:
        if not isinstance(timeout, (int, float)) or isinstance(timeout, bool) or timeout <= 0:
            raise ManifestError("%s: timeout must be a positive number" % where)

    if "expect" in raw and raw["expect"] is not None:
        if not isinstance(raw["expect"], dict):
            raise ManifestError("%s: expect must be an object" % where)
        if not raw["expect"]:
            raise ManifestError("%s: expect must define at least one field" % where)
        expect = build_expect(raw["expect"], where)
    else:
        # Legacy android-s3.json style top-level keys.
        legacy = {
            k: raw[k]
            for k in ("status", "stdout_hex", "stdout_b64", "stderr_hex", "stderr_b64")
            if k in raw
        }
        if legacy:
            if "status" in legacy:
                legacy["exit"] = legacy.pop("status")
            expect = build_expect(legacy, where)
        else:
            expect = None

    return {
        "name": name,
        "bin": bin_name,
        "argv": argv,
        "stdin": stdin,
        "env": env,
        "files": files,
        "cwd": cwd,
        "timeout": timeout,
        "expect": expect,
    }


def load_manifest(path: str):
    """Load a manifest file -> (artifacts {name: host_path}, raw cases list)."""
    data = load_json_file(path)
    if not isinstance(data, dict):
        raise ManifestError("%s: manifest must be a JSON object" % path)
    arts = data.get("artifacts")
    if not isinstance(arts, list) or not arts:
        raise ManifestError("%s: 'artifacts' must be a non-empty list" % path)
    artifacts = {}
    for i, a in enumerate(arts):
        if not isinstance(a, dict) or not isinstance(a.get("name"), str) or not isinstance(
            a.get("path"), str
        ):
            raise ManifestError("%s: artifacts[%d] needs 'name' and 'path'" % (path, i))
        if a["name"] in artifacts:
            raise ManifestError("%s: duplicate artifact name %r" % (path, a["name"]))
        if not CASE_NAME_RE.match(a["name"]):
            raise ManifestError(
                "%s: artifact name %r must match [A-Za-z0-9._-]+" % (path, a["name"])
            )
        artifacts[a["name"]] = a["path"]
    cases = data.get("cases")
    if not isinstance(cases, list) or not cases:
        raise ManifestError("%s: 'cases' must be a non-empty list" % path)
    seen = set()
    for raw in cases:
        nm = raw.get("name") if isinstance(raw, dict) else None
        if nm in seen:
            raise ManifestError("%s: duplicate case name %r" % (path, nm))
        seen.add(nm)
    return artifacts, cases


def join_corpus(cases_normalized, corpus_cases):
    """Attach corpus expectations to already-normalized manifest cases.

    If any corpus entry has a ``name``, matching is by name (every manifest
    case must find exactly one). Otherwise matching is positional and both
    lists must have equal length. Corpus ``argv`` (with ``{ROOT}``
    placeholders) and ``stdin_b64``/``stdin_hex`` override the manifest;
    corpus ``expect`` supplies the expectation.
    """
    named = any(isinstance(c, dict) and "name" in c for c in corpus_cases)
    out = []
    for i, mcase in enumerate(cases_normalized):
        merged = dict(mcase)
        if named:
            matches = [
                c
                for c in corpus_cases
                if isinstance(c, dict) and c.get("name") == mcase["name"]
            ]
            if len(matches) != 1:
                raise ManifestError(
                    "corpus has %d entries named %r (need exactly 1)"
                    % (len(matches), mcase["name"])
                )
            entry = matches[0]
        else:
            if len(corpus_cases) != len(cases_normalized):
                raise ManifestError(
                    "corpus has %d cases but manifest has %d (no names to match by)"
                    % (len(corpus_cases), len(cases_normalized))
                )
            entry = corpus_cases[i] if isinstance(corpus_cases[i], dict) else {}
        if "argv" in entry:
            if not isinstance(entry["argv"], list):
                raise ManifestError("corpus argv must be a list")
            for item in entry["argv"]:  # early validation
                argv_token(item)
            merged["argv"] = entry["argv"]
        if "stdin_b64" in entry:
            merged["stdin"] = b64_to_bytes(entry["stdin_b64"], "corpus stdin_b64")
        if "stdin_hex" in entry:
            merged["stdin"] = hex_to_bytes(entry["stdin_hex"], "corpus stdin_hex")
        if "expect" in entry:
            if not isinstance(entry["expect"], dict):
                raise ManifestError("corpus expect must be an object")
            merged["expect"] = build_expect(entry["expect"], "corpus case")
        out.append(merged)
    return out


# --------------------------------------------------------------------------
# Device command composition
# --------------------------------------------------------------------------


def compose_case_command(case: dict, run_dir: str, cwd_rel=None) -> dict:
    """Build the exact device shell command for one case.

    Shape (cwd shown for the non-trivial case)::

        cd <run_dir> && mkdir -p <run_dir>/<cwd> && cd <run_dir>/<cwd> && \
            cat <stdin> | [ENV=... ] [timeout T] ./<bin> <args> \
            > <stdout.bin> 2> <stderr.bin>; echo __CHIMERA_EXIT__=$?

    Returns a dict with ``command`` plus the device paths used for stdout,
    stderr and stdin capture.
    """
    name = case["name"]
    stdout_path = "%s/stdout.%s.bin" % (run_dir, name)
    stderr_path = "%s/stderr.%s.bin" % (run_dir, name)
    if case["stdin"] is not None:
        stdin_path = "%s/stdin.%s.bin" % (run_dir, name)
    else:
        stdin_path = "/dev/null"

    if cwd_rel is None:
        cwd_rel = case.get("cwd")
    if cwd_rel:
        cwd_full = "%s/%s" % (run_dir, cwd_rel.rstrip("/"))
        cd = "cd %s && mkdir -p %s && cd %s" % (
            sh_quote(run_dir),
            sh_quote(cwd_full),
            sh_quote(cwd_full),
        )
    else:
        cwd_full = run_dir
        cd = "cd %s" % sh_quote(run_dir)

    right = []
    if case["env"]:
        right.append(
            " ".join("%s=%s" % (k, sh_quote(v)) for k, v in sorted(case["env"].items()))
        )
    if case["timeout"] is not None:
        timeout = case["timeout"]
        if isinstance(timeout, float) and timeout.is_integer():
            timeout = int(timeout)
        right.append("timeout %s" % timeout)
    exe_argv = [sh_quote("./" + case["bin"])]
    if case["argv"]:
        exe_argv.append(quote_argv(case["argv"]))
    right.append(" ".join(exe_argv))
    cat_in = "/dev/null" if stdin_path == "/dev/null" else sh_quote(stdin_path)
    pipeline = ["cat " + cat_in, " ".join(right)]

    command = (
        "%s && %s >%s 2>%s; echo %s=$?"
        % (
            cd,
            " | ".join(pipeline),
            sh_quote(stdout_path),
            sh_quote(stderr_path),
            STATUS_MARKER,
        )
    )
    return {
        "command": command,
        "stdout_path": stdout_path,
        "stderr_path": stderr_path,
        "stdin_path": stdin_path if case["stdin"] is not None else None,
        "cwd": cwd_full,
    }


# --------------------------------------------------------------------------
# adb plumbing
# --------------------------------------------------------------------------


class Stager:
    """Stage files so that the chosen adb binary can actually read them.

    The default adb is a Windows exe reached through WSL interop; it cannot
    open ``/home/...`` paths, so artifacts are copied into a fresh temp dir
    on the Windows filesystem (``/mnt/c/Users/*/AppData/Local/Temp``) and
    pushed from there using ``C:/...`` style paths. A WSL-native adb pushes
    WSL paths directly with no copying.
    """

    def __init__(self, adb_path: str, push_tmp=None):
        self.windows_exe = adb_path.startswith("/mnt/")
        self.push_tmp = push_tmp
        self._tmpdir = None
        self._counter = 0

    def _ensure_tmp(self) -> str:
        if self._tmpdir is not None:
            return self._tmpdir
        if self.push_tmp:
            base = self.push_tmp
            if not os.path.isdir(base):
                raise HarnessError("--push-tmp %r does not exist" % base)
        else:
            candidates = sorted(glob.glob("/mnt/c/Users/*/AppData/Local/Temp"))
            candidates.append("/mnt/c/Windows/Temp")
            base = None
            for cand in candidates:
                probe = os.path.join(cand, "chimera-probe-%d" % os.getpid())
                try:
                    os.mkdir(probe)
                    os.rmdir(probe)
                    base = cand
                    break
                except OSError:
                    continue
            if base is None:
                raise HarnessError(
                    "no writable Windows temp dir found for adb.exe staging; "
                    "pass --push-tmp explicitly"
                )
        self._tmpdir = tempfile.mkdtemp(prefix="chimera-android-push-", dir=base)
        return self._tmpdir

    def stage(self, src_path: str, arcname: str) -> str:
        """Return a path suitable for the configured adb to push."""
        src_path = os.path.abspath(src_path)
        if not os.path.exists(src_path):
            raise HarnessError("artifact %r does not exist" % src_path)
        if not self.windows_exe:
            return src_path
        tmp = self._ensure_tmp()
        self._counter += 1
        safe = "%03d-%s" % (self._counter, arcname)
        dst = os.path.join(tmp, safe)
        if os.path.isdir(src_path):
            shutil.copytree(src_path, dst)
        else:
            shutil.copyfile(src_path, dst)
        return self._to_windows_path(dst)

    @staticmethod
    def _to_windows_path(p: str) -> str:
        m = re.match(r"^/mnt/([A-Za-z])/(.*)$", p)
        if m:
            return "%s:/%s" % (m.group(1).upper(), m.group(2))
        if p.startswith(("/home/", "/tmp/", "/mnt/")):
            raise HarnessError("path %r is not Windows-visible; adb.exe cannot read it" % p)
        return p

    def cleanup(self):
        if self._tmpdir and os.path.isdir(self._tmpdir):
            shutil.rmtree(self._tmpdir, ignore_errors=True)
        self._tmpdir = None


class Adb:
    """Thin adb wrapper (binary-safe where it matters)."""

    def __init__(self, adb_path: str, serial=None, default_timeout=120):
        self.adb_path = adb_path
        self.serial = serial
        self.default_timeout = default_timeout
        if not os.path.exists(adb_path):
            raise HarnessError("adb not found at %r (use --adb)" % adb_path)

    def _base(self):
        cmd = [self.adb_path]
        if self.serial:
            cmd += ["-s", self.serial]
        return cmd

    def run(self, args, timeout=None, binary=False):
        timeout = timeout if timeout is not None else self.default_timeout
        try:
            proc = subprocess.run(
                self._base() + args,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=timeout,
            )
        except subprocess.TimeoutExpired:
            raise HarnessError("adb %r exceeded %ss watchdog" % (args[:2], timeout))
        except OSError as exc:
            raise HarnessError("cannot execute adb %r: %s" % (self.adb_path, exc))
        if binary:
            return proc.returncode, proc.stdout, proc.stderr
        text = proc.stdout.decode("utf-8", "replace")
        errt = proc.stderr.decode("utf-8", "replace")
        return proc.returncode, text, errt

    def shell(self, command: str, timeout=None):
        """Run a command through the device shell; returns (rc, output, stderr)."""
        return self.run(["shell", command], timeout=timeout)

    def exec_out(self, command: str, timeout=None):
        """Raw-transport execution; returns (rc, stdout_bytes, stderr_bytes)."""
        return self.run(["exec-out", command], timeout=timeout, binary=True)

    def push(self, local_path: str, device_path: str, timeout=180):
        return self.run(["push", local_path, device_path], timeout=timeout)

    def devices(self):
        rc, text, errt = self.run(["devices"])
        if rc != 0:
            raise HarnessError("adb devices failed: %s" % errt.strip())
        found = []
        for line in text.splitlines()[1:]:
            line = line.strip()
            if not line or line.startswith("List of devices"):
                continue
            parts = line.split()
            if len(parts) >= 2:
                found.append((parts[0], parts[1]))
        return found

    def resolve_serial(self, wanted=None):
        found = self.devices()
        online = [s for s, state in found if state == "device"]
        if wanted:
            states = dict(found)
            if wanted not in states:
                raise HarnessError(
                    "serial %r not attached; adb sees: %s"
                    % (wanted, ", ".join("%s(%s)" % x for x in found) or "nothing")
                )
            if states[wanted] != "device":
                raise HarnessError(
                    "serial %r is in state %r, not 'device'" % (wanted, states[wanted])
                )
            return wanted
        if len(online) == 1:
            return online[0]
        if not online:
            raise HarnessError(
                "no device online (adb devices: %s)"
                % (", ".join("%s(%s)" % x for x in found) or "nothing")
            )
        raise HarnessError("multiple devices online, pass --serial: %s" % ", ".join(online))

    def device_props(self) -> dict:
        props = [
            "ro.product.model",
            "ro.product.brand",
            "ro.product.device",
            "ro.build.version.release",
            "ro.build.version.sdk",
            "ro.product.cpu.abi",
            "ro.product.cpu.abilist",
            "ro.build.fingerprint",
        ]
        script = (
            "; ".join('echo "%s=$(getprop %s)"' % (p, p) for p in props)
            + '; echo "uname_m=$(uname -m)"'
        )
        rc, text, errt = self.shell(script)
        if rc != 0:
            raise HarnessError("getprop failed: %s" % errt.strip())
        out = {}
        for line in text.splitlines():
            line = line.strip("\r\n")
            if "=" in line:
                key, _, val = line.partition("=")
                out[key.strip()] = val.strip()
        missing = [p for p in props + ["uname_m"] if p not in out]
        if missing:
            raise HarnessError("missing device props: %s" % missing)
        return out


# --------------------------------------------------------------------------
# Harness
# --------------------------------------------------------------------------


def utcnow() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def expected_to_receipt(expected: dict) -> dict:
    """Render expectation in receipt form (hex + b64)."""
    out = {}
    if "exit" in expected:
        out["exit"] = expected["exit"]
    for stream in ("stdout", "stderr"):
        if stream in expected:
            out[stream + "_hex"] = bytes_to_hex(expected[stream])
            out[stream + "_b64"] = bytes_to_b64(expected[stream])
    return out


class AndroidHarness:
    def __init__(self, args):
        self.args = args
        self.device_root = args.device_root
        self.run_name = args.run_name or (
            "run-" + utcnow().replace(":", "").replace("-", "")
        )
        self.run_dir = "%s/%s" % (self.device_root, self.run_name)
        self.adb = Adb(args.adb)
        self.stager = Stager(args.adb, args.push_tmp)
        self.artifact_records = []
        self.case_records = []
        self.started = utcnow()

    # -- device prep -------------------------------------------------------

    def device_shell_ok(self, command: str, what: str):
        rc, text, errt = self.adb.shell(command)
        if rc != 0 or errt.strip():
            raise HarnessError("%s failed: rc=%d stderr=%r out=%r" % (what, rc, errt, text))
        return text

    def prepare_run_dir(self):
        self.device_shell_ok(
            "rm -rf %s && mkdir -p %s" % (sh_quote(self.run_dir), sh_quote(self.run_dir)),
            "create run dir",
        )

    def clean_run_dir(self):
        self.adb.shell("rm -rf %s" % sh_quote(self.run_dir))

    # -- artifacts ---------------------------------------------------------

    def push_and_verify(self, entries):
        """Push [{device, name, host, mode}] entries; verify device sha256.

        Returns {device_path: host_sha256}. Raises on push failure or any
        host/device hash mismatch.
        """
        hashes = {}
        push_list = []
        for entry in entries:
            host_hash = sha256_file(entry["host"])
            hashes[entry["device"]] = host_hash
            staged = self.stager.stage(entry["host"], entry["name"])
            push_list.append((entry, staged, host_hash))
        for entry, staged, _ in push_list:
            rc, _text, errt = self.adb.push(staged, entry["device"])
            if rc != 0:
                raise HarnessError(
                    "push %s -> %s failed: %s" % (entry["host"], entry["device"], errt.strip())
                )
            self.device_shell_ok(
                "chmod %s %s" % (entry["mode"], sh_quote(entry["device"])),
                "chmod %s" % entry["device"],
            )
        # Recompute every hash on the device and compare.
        dev_paths = [e["device"] for e in entries]
        cmd = "sha256sum " + " ".join(sh_quote(p) for p in dev_paths)
        rc, text, errt = self.adb.shell(cmd)
        if rc != 0:
            raise HarnessError("device sha256sum failed: %s" % errt.strip())
        device_map = parse_sha256sum(text)
        for entry in entries:
            dev_hash = device_map.get(entry["device"])
            if dev_hash is None:
                raise HarnessError("device did not report hash for %s" % entry["device"])
            if dev_hash != hashes[entry["device"]]:
                raise HarnessError(
                    "HASH MISMATCH for %s: host %s device %s"
                    % (entry["device"], hashes[entry["device"]], dev_hash)
                )
        return hashes

    def stage_artifacts(self, artifacts):
        entries = []
        for name, host_path in sorted(artifacts.items()):
            if not os.path.exists(host_path):
                raise HarnessError("artifact %r (%r) does not exist" % (name, host_path))
            entries.append(
                {
                    "name": name,
                    "host": host_path,
                    "device": "%s/%s" % (self.run_dir, name),
                    "mode": "700",
                    "kind": "artifact",
                }
            )
        hashes = self.push_and_verify(entries)
        for entry in entries:
            self.artifact_records.append(
                {
                    "name": entry["name"],
                    "host_path": os.path.abspath(entry["host"]),
                    "bytes": os.path.getsize(entry["host"]),
                    "host_sha256": hashes[entry["device"]],
                    "device_path": entry["device"],
                    "device_sha256": hashes[entry["device"]],
                    "hash_match": True,
                    "mode": entry["mode"],
                }
            )
        return hashes

    # -- cases -------------------------------------------------------------

    def run_case(self, case: dict):
        record = {
            "name": case["name"],
            "bin": case["bin"],
            "argv": [i if isinstance(i, str) else {"hex": i["hex"]} for i in case["argv"]],
            "env": case["env"],
            "cwd": case["cwd"],
            "timeout": case["timeout"],
            "stdin_bytes": len(case["stdin"]) if case["stdin"] is not None else 0,
            "stdin_sha256": None,
            "files": [],
            "mismatches": [],
            "started_utc": utcnow(),
        }
        t0 = time.monotonic()
        try:
            self._run_case_inner(case, record)
        except HarnessError as exc:
            record["error"] = str(exc)
            record["pass"] = False
        record["finished_utc"] = utcnow()
        record["duration_s"] = round(time.monotonic() - t0, 3)
        return record

    def _push_stdin(self, case: dict, record: dict):
        name = case["name"]
        with tempfile.NamedTemporaryFile(
            prefix="chimera-stdin-%s-" % name, suffix=".bin", delete=False
        ) as fh:
            fh.write(case["stdin"])
            stdin_host = fh.name
        try:
            entry = {
                "name": "stdin.%s.bin" % name,
                "host": stdin_host,
                "device": "%s/stdin.%s.bin" % (self.run_dir, name),
                "mode": "600",
                "kind": "stdin",
            }
            hashes = self.push_and_verify([entry])
            record["stdin_sha256"] = hashes[entry["device"]]
        finally:
            os.unlink(stdin_host)

    def _run_case_inner(self, case: dict, record: dict):
        name = case["name"]
        if case["stdin"] is not None:
            self._push_stdin(case, record)
        for entry in case["files"]:
            device = "%s/%s" % (self.run_dir, entry["dest"])
            parent = os.path.dirname(device)
            self.device_shell_ok("mkdir -p %s" % sh_quote(parent), "mkdir for file")
            host_hash = sha256_file(entry["host"])
            staged = self.stager.stage(entry["host"], os.path.basename(entry["dest"]))
            rc, _text, errt = self.adb.push(staged, device)
            if rc != 0:
                raise HarnessError(
                    "push %s -> %s failed: %s" % (entry["host"], device, errt.strip())
                )
            self.device_shell_ok("chmod 600 %s" % sh_quote(device), "chmod file")
            record["files"].append(
                {"host": entry["host"], "dest": entry["dest"], "sha256": host_hash}
            )

        composed = compose_case_command(case, self.run_dir, cwd_rel=case["cwd"])
        record["device_command"] = composed["command"]
        record["stream_retrieval"] = {
            "stdout": "adb exec-out 'cat %s'" % sh_quote(composed["stdout_path"]),
            "stderr": "adb exec-out 'cat %s'" % sh_quote(composed["stderr_path"]),
        }
        watchdog = (case["timeout"] or 0) + self.args.host_watchdog
        rc, text, errt = self.adb.shell(composed["command"], timeout=watchdog)
        record["adb_shell_exit"] = rc
        if errt.strip():
            record["adb_shell_stderr"] = errt.strip()[:2000]
        exit_status = parse_status_text(text)
        record["actual"] = {"exit": exit_status, "timed_out": exit_status == 124}

        method = self.args.transfer
        streams = {}
        for stream, path in (
            ("stdout", composed["stdout_path"]),
            ("stderr", composed["stderr_path"]),
        ):
            if method == "cat":
                out_rc, out_bytes, out_err = self.adb.exec_out(
                    "cat %s" % sh_quote(path), timeout=120
                )
            else:  # base64
                out_rc, out_bytes, out_err = self.adb.exec_out(
                    "base64 %s" % sh_quote(path), timeout=120
                )
                stripped = out_bytes.replace(b"\r", b"").replace(b"\n", b"")
                try:
                    out_bytes = base64.b64decode(stripped, validate=True)
                except (binascii.Error, ValueError) as exc:
                    raise HarnessError("base64 stream decode failed: %s" % exc)
            if out_rc != 0:
                raise HarnessError(
                    "exec-out %s failed rc=%d: %r" % (path, out_rc, out_err[:400])
                )
            streams[stream] = out_bytes

        record["actual"].update(
            {
                "stdout_bytes": len(streams["stdout"]),
                "stdout_hex": bytes_to_hex(streams["stdout"]),
                "stdout_b64": bytes_to_b64(streams["stdout"]),
                "stderr_bytes": len(streams["stderr"]),
                "stderr_hex": bytes_to_hex(streams["stderr"]),
                "stderr_b64": bytes_to_b64(streams["stderr"]),
            }
        )
        actual_for_compare = {
            "exit": exit_status,
            "stdout": streams["stdout"],
            "stderr": streams["stderr"],
        }
        expected = case["expect"]
        record["expected"] = None if expected is None else expected_to_receipt(expected)
        passed, mismatches = compare_case(expected, actual_for_compare)
        record["pass"] = passed
        record["mismatches"] = mismatches

    # -- orchestration -----------------------------------------------------

    def run(self, artifacts, cases):
        serial = self.adb.resolve_serial(self.args.serial)
        self.adb.serial = serial
        props = self.adb.device_props()
        version_rc, version_out, _ = self.adb.run(["version"])
        adb_version = version_out.strip() if version_rc == 0 else "unknown"

        self.prepare_run_dir()
        print(
            "device serial=%s %s %s (Android %s / SDK %s, %s)"
            % (
                serial,
                props.get("ro.product.model"),
                props.get("uname_m"),
                props.get("ro.build.version.release"),
                props.get("ro.build.version.sdk"),
                props.get("ro.product.cpu.abi"),
            )
        )
        self.stage_artifacts(artifacts)
        print(
            "artifacts: %d pushed, on-device sha256 verified"
            % len(self.artifact_records)
        )

        failures = 0
        recorded = 0
        for case in cases:
            eff_case = dict(case)
            eff_case["argv"] = substitute_root(case["argv"], self.run_dir)
            record = self.run_case(eff_case)
            self.case_records.append(record)
            if record["pass"] is True:
                mark = "PASS"
            elif record["pass"] is False:
                mark = "FAIL"
                failures += 1
            else:
                mark = "REC "
                recorded += 1
            detail = "; ".join(record.get("mismatches", [])) or record.get("error", "")
            actual = record.get("actual") or {}
            print(
                "[%s] %-18s exit=%-4s stdout=%-6s stderr=%-6s %s"
                % (
                    mark,
                    record["name"],
                    actual.get("exit"),
                    actual.get("stdout_bytes"),
                    actual.get("stderr_bytes"),
                    detail[:160],
                )
            )
        with_expect = sum(1 for c in self.case_records if c.get("pass") is not None)
        summary = {
            "total_cases": len(self.case_records),
            "cases_with_expectation": with_expect,
            "passed_count": with_expect - failures,
            "failed_count": failures,
            "recorded_only": recorded,
            "passed": failures == 0 and with_expect > 0,
        }
        receipt = self.build_receipt(props, adb_version, summary)
        return receipt, summary

    def build_receipt(self, props, adb_version, summary):
        return {
            "tool": "tools/v2/android_run.py",
            "label": self.args.label,
            "compiler_commit": self.args.compiler_commit,
            "started_utc": self.started,
            "finished_utc": utcnow(),
            "adb": {
                "path": self.args.adb,
                "windows_exe": self.stager.windows_exe,
                "version": adb_version,
                "serial": self.adb.serial,
                "transport": "adb",
                "stream_transfer": self.args.transfer,
                "status_capture": "echo %s=$?" % STATUS_MARKER,
            },
            "device": {
                "model": props.get("ro.product.model"),
                "brand": props.get("ro.product.brand"),
                "device": props.get("ro.product.device"),
                "android_release": props.get("ro.build.version.release"),
                "sdk": self._as_int(props.get("ro.build.version.sdk")),
                "abi": props.get("ro.product.cpu.abi"),
                "abilist": props.get("ro.product.cpu.abilist"),
                "uname_m": props.get("uname_m"),
                "fingerprint": props.get("ro.build.fingerprint"),
                "serial": self.adb.serial,
            },
            "device_root": self.device_root,
            "run_name": self.run_name,
            "run_dir": self.run_dir,
            "kept": bool(self.args.keep),
            "manifest": {
                "path": os.path.abspath(self.args.manifest),
                "sha256": sha256_file(self.args.manifest),
            },
            "expect_from": (
                {
                    "path": os.path.abspath(self.args.expect_from),
                    "sha256": sha256_file(self.args.expect_from),
                }
                if self.args.expect_from
                else None
            ),
            "artifacts": self.artifact_records,
            "binaries": {
                a["name"]: a["device_sha256"]
                for a in self.artifact_records
                if a["mode"] == "700"
            },
            **summary,
            "cases": self.case_records,
            "notes": self.args.notes,
        }

    @staticmethod
    def _as_int(value):
        try:
            return int(value)
        except (TypeError, ValueError):
            return value

    def finish(self):
        if self.args.keep:
            print("run dir kept: %s" % self.run_dir)
        else:
            self.clean_run_dir()
            print("run dir cleaned: %s" % self.run_dir)
        self.stager.cleanup()


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------


def parse_args(argv):
    p = argparse.ArgumentParser(
        description=(
            "Run a manifest of CLI cases on a physical Android device "
            "(byte-exact receipt)."
        )
    )
    p.add_argument("--adb", default=DEFAULT_ADB, help="path to the adb binary")
    p.add_argument("--serial", default=None, help="device serial (required if several are online)")
    p.add_argument("--device-root", default=DEFAULT_DEVICE_ROOT)
    p.add_argument("--run-name", default=None, help="run directory name under --device-root")
    p.add_argument("--manifest", required=True, help="cases manifest JSON")
    p.add_argument("--expect-from", default=None, help="x86 oracle corpus JSON to compare against")
    p.add_argument("--out", default=None, help="receipt JSON output path")
    p.add_argument("--keep", action="store_true", help="keep the device run directory")
    p.add_argument("--push-tmp", default=None, help="Windows-visible staging dir for adb.exe pushes")
    p.add_argument(
        "--transfer",
        choices=("cat", "base64"),
        default="cat",
        help="stream retrieval method (default: exec-out cat)",
    )
    p.add_argument(
        "--host-watchdog",
        type=float,
        default=120.0,
        help="extra host-side watchdog seconds per case (default 120)",
    )
    p.add_argument(
        "--timeout-default",
        type=float,
        default=None,
        help="device-side timeout for cases without one",
    )
    p.add_argument(
        "--case", default=None, help="run only cases whose name contains this substring"
    )
    p.add_argument("--label", default=None)
    p.add_argument("--compiler-commit", default=None)
    p.add_argument("--notes", default=None)
    args = p.parse_args(argv)
    if args.run_name and not CASE_NAME_RE.match(args.run_name):
        p.error("--run-name must match [A-Za-z0-9._-]+")
    return args


def main(argv=None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    harness = AndroidHarness(args)
    try:
        artifacts, raw_cases = load_manifest(args.manifest)
        cases = [normalize_case(raw, artifacts, i) for i, raw in enumerate(raw_cases)]
        if args.expect_from:
            corpus = load_json_file(args.expect_from)
            corpus_cases = corpus.get("cases") if isinstance(corpus, dict) else corpus
            if not isinstance(corpus_cases, list):
                raise ManifestError(
                    "%s: corpus must be an object with 'cases' or a list" % args.expect_from
                )
            cases = join_corpus(cases, corpus_cases)
        if args.timeout_default is not None:
            for case in cases:
                if case["timeout"] is None:
                    case["timeout"] = args.timeout_default
        if args.case:
            cases = [c for c in cases if args.case in c["name"]]
            if not cases:
                raise ManifestError("no case name contains %r" % args.case)

        receipt, summary = harness.run(artifacts, cases)
        if args.out:
            out_dir = os.path.dirname(os.path.abspath(args.out))
            if out_dir:
                os.makedirs(out_dir, exist_ok=True)
            with open(args.out, "w", encoding="utf-8") as fh:
                json.dump(receipt, fh, indent=2)
                fh.write("\n")
            print("receipt written: %s" % os.path.abspath(args.out))
        harness.finish()
        print(
            "TOTAL: %d/%d passed, %d failed, %d recorded-only"
            % (
                summary["passed_count"],
                summary["cases_with_expectation"],
                summary["failed_count"],
                summary["recorded_only"],
            )
        )
        return 0 if summary["failed_count"] == 0 else 1
    except HarnessError as exc:
        print("ERROR: %s" % exc, file=sys.stderr)
        harness.finish()
        return 2


if __name__ == "__main__":
    sys.exit(main())
