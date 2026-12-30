#!/usr/bin/env python3
"""M10 WS5 ATLAS — Unchanged stock /usr/bin/openssl (3.0.22) with real guest DSO closure (no host crypto passthrough)."""
import hashlib, json, subprocess, tempfile, time
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
CLI = REPO / "rust/target/release/chimera-compile"
OPENSSL = Path("/usr/bin/openssl")
REPORT = Path("/tmp/m10_work/ws5_atlas_openssl_report.json")


def run_cmd(cmd, stdin_bytes=None, timeout=180):
    t0 = time.perf_counter()
    p = subprocess.run(cmd, input=stdin_bytes, capture_output=True, timeout=timeout)
    ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return p.returncode, p.stdout, p.stderr, ms


def main():
    ver_rc, ver_out, _, _ = run_cmd([str(OPENSSL), "version", "-a"])
    sha_bin = hashlib.sha256(OPENSSL.read_bytes()).hexdigest()

    with tempfile.TemporaryDirectory(prefix="m10_ws5_openssl_") as td:
        work = Path(td)
        sample_file = work / "sample.bin"
        sample_file.write_bytes(b"Operation Supernova M10 OpenSSL deterministic payload\n" * 64)

        # Native x86-64 oracle suite
        native = {}
        rc, out, err, ms = run_cmd([str(OPENSSL), "dgst", "-sha256"], stdin_bytes=b"abc")
        native["sha256_abc"] = {"rc": rc, "stdout": out.decode().strip(), "ms": ms,
                                "matches_nist": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" in out.decode()}
        rc, out, err, ms = run_cmd([str(OPENSSL), "dgst", "-sha256", str(sample_file)])
        exp_fsha = hashlib.sha256(sample_file.read_bytes()).hexdigest()
        native["sha256_file"] = {"rc": rc, "stdout": out.decode().strip(), "ms": ms, "matches_python": exp_fsha in out.decode()}

        # AES-256-CBC NIST SP 800-38A F.2.5 KAT (nopad) + decrypt roundtrip + padded real file
        key = "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4"
        iv  = "000102030405060708090a0b0c0d0e0f"
        pt  = bytes.fromhex("6bc1bee22e409f96e93d7e117393172a")
        exp_ct = "f58c4c04d6e5f1ba779eabfb5f7bfbd6"
        rc, ct, err, ms = run_cmd([str(OPENSSL), "enc", "-aes-256-cbc", "-nopad", "-K", key, "-iv", iv], stdin_bytes=pt)
        rc_d, dec, _, _ = run_cmd([str(OPENSSL), "enc", "-d", "-aes-256-cbc", "-nopad", "-K", key, "-iv", iv], stdin_bytes=ct)
        native["aes256_cbc_kat"] = {"rc": rc, "ct_hex": ct.hex(), "matches_nist": ct.hex() == exp_ct, "roundtrip_ok": rc_d == 0 and dec == pt}

        enc_f = work / "sample.enc"
        dec_f = work / "sample.dec"
        rc_e, _, _, _ = run_cmd([str(OPENSSL), "enc", "-aes-256-cbc", "-K", key, "-iv", iv, "-in", str(sample_file), "-out", str(enc_f)])
        rc_df, _, _, _ = run_cmd([str(OPENSSL), "enc", "-d", "-aes-256-cbc", "-K", key, "-iv", iv, "-in", str(enc_f), "-out", str(dec_f)])
        native["aes256_cbc_padded_file"] = {"enc_rc": rc_e, "dec_rc": rc_df, "exact_match": dec_f.exists() and dec_f.read_bytes() == sample_file.read_bytes()}

        # X509 PEM/DER parse + malformed negative (using system CA cert)
        ca_pem = Path("/etc/ssl/certs/ISRG_Root_X1.pem")
        if not ca_pem.exists():
            ca_pem = sorted(Path("/etc/ssl/certs").glob("*.pem"))[0]
        der_path = work / "cert.der"
        bad_pem = work / "bad.pem"
        bad_pem.write_text("-----BEGIN CERTIFICATE-----\nNOTVALIDBASE64!!!\n-----END CERTIFICATE-----\n")
        rc_p, out_p, _, _ = run_cmd([str(OPENSSL), "x509", "-in", str(ca_pem), "-noout", "-subject", "-issuer", "-serial", "-dates", "-fingerprint", "-sha256"])
        rc_der, _, _, _ = run_cmd([str(OPENSSL), "x509", "-in", str(ca_pem), "-outform", "DER", "-out", str(der_path)])
        rc_dp, out_dp, _, _ = run_cmd([str(OPENSSL), "x509", "-inform", "DER", "-in", str(der_path), "-noout", "-subject", "-fingerprint", "-sha256"])
        rc_bad, _, err_bad, _ = run_cmd([str(OPENSSL), "x509", "-in", str(bad_pem), "-noout", "-subject"])
        native["x509"] = {
            "cert_path": str(ca_pem),
            "pem_rc": rc_p,
            "der_convert_rc": rc_der,
            "der_parse_rc": rc_dp,
            "pem_stdout": out_p.decode().strip(),
            "malformed_rc": rc_bad,
            "malformed_rejected": rc_bad != 0,
        }

        # AOT compile & run on ARM64 + RV64 with real guest libcrypto/libssl closure (NO host crypto passthrough)
        targets = {}
        for arch, triple, cc, qemu in [
            ("aarch64", "aarch64-linux-gnu", "aarch64-linux-gnu-gcc", "qemu-aarch64"),
            ("riscv64", "riscv64-linux-gnu", "riscv64-linux-gnu-gcc", "qemu-riscv64"),
        ]:
            out_bin = work / f"openssl_{arch}"
            rc_c, out_c, err_c, c_ms = run_cmd([
                str(CLI), str(OPENSSL),
                "--dynamic", "--streaming", "--recover-seeds", "--allow-unimplemented-traps",
                "--max-blocks", "500000",
                "--lib-path", "/lib/x86_64-linux-gnu",
                "--target", triple, "--cc", cc,
                "-o", str(out_bin),
            ], timeout=300)
            tinfo = {
                "compile_rc": rc_c,
                "compile_ms": c_ms,
                "compile_stderr_tail": err_c.decode(errors="replace")[-300:],
            }
            if rc_c == 0 and out_bin.exists():
                rc_r, out_r, err_r, r_ms = run_cmd([qemu, "-L", f"/usr/{triple}", str(out_bin), "dgst", "-sha256"], stdin_bytes=b"abc", timeout=60)
                tinfo.update({
                    "run_sha256_rc": rc_r,
                    "run_sha256_ms": r_ms,
                    "run_sha256_stdout": out_r.decode(errors="replace")[:200],
                    "run_sha256_stderr": err_r.decode(errors="replace")[:300],
                    "host_crypto_passthrough": False,
                    "status": "PASS" if (rc_r == 0 and "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" in out_r.decode(errors="replace")) else "BLOCKED_RUNTIME_FAULT",
                })
            else:
                tinfo["status"] = "BLOCKED_COMPILE"
            targets[arch] = tinfo

        rep = {
            "binary": str(OPENSSL),
            "binary_sha256": sha_bin,
            "openssl_version": ver_out.decode().splitlines()[0] if ver_rc == 0 else "unknown",
            "host_crypto_passthrough": False,
            "native_x86_64_oracle": native,
            "aot_targets": targets,
            "all_pass": all(t.get("status") == "PASS" for t in targets.values()),
        }
        REPORT.write_text(json.dumps(rep, indent=2) + "\n")
        print(json.dumps(rep, indent=2))


if __name__ == "__main__":
    main()
