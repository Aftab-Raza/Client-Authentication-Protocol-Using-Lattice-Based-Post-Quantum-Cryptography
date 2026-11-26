"""Build the real LightSaber helper. Python 3.10+ and GCC or Clang required."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess

ROOT = Path(__file__).resolve().parent
SOURCES = ["pack_unpack.c", "poly.c", "fips202.c", "verify.c", "cbd.c",
           "SABER_indcpa.c", "kem.c"]

def build(cc=None):
    cc = cc or os.environ.get("CC") or shutil.which("gcc") or shutil.which("clang")
    if not cc:
        raise SystemExit("Install GCC/MinGW-w64 or Clang, then run python build_native.py.")
    vendor = ROOT / "vendor" / "saber"
    binary = ROOT / "native" / ("lightsaber.exe" if os.name == "nt" else "lightsaber")
    cmd = [cc, "-O2", "-std=c99", "-fwrapv", "-I", str(vendor),
           str(ROOT / "native" / "kem_cli.c")]
    cmd += [str(vendor / name) for name in SOURCES]
    cmd += ["-o", str(binary)]
    if os.name == "nt":
        cmd += ["-static", "-lbcrypt"]
    subprocess.run(cmd, check=True)
    metadata = {
        "platform": platform.platform(), "compiler": subprocess.check_output(
            [cc, "--version"], text=True).splitlines()[0],
        "command": cmd, "binary_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
        "source_commit": "f7f39e4db2f3e22a21e1dd635e0601caae2b4510",
        "algorithm": "LightSaber", "rng": "OS CSPRNG (upstream rng.c excluded)"}
    (ROOT / "native" / "build-info.json").write_text(json.dumps(metadata, indent=2) + "\n")
    print(f"Built {binary}")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cc", help="Compiler executable path")
    build(parser.parse_args().cc)
