"""One-time local build. Only download a pinned compiler when setup requests it."""

import argparse
import hashlib
import json
import platform
import subprocess
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parents[2]
SANDBOX = ROOT / "_sandbox"
VERSION = "0.8.24+commit.e11b9ed9"
# SHA-256 from https://binaries.soliditylang.org/{platform}/list.json
COMPILERS = {
    "linux-amd64": "fb03a29a517452b9f12bcf459ef37d0a543765bb3bbc911e70a87d6a37c30d5f",
    "macosx-amd64": "cc2d44c706905ccc382f484625dff61d741e0c24232d226f139a6835fc644f3f",
}


def compiler():
    if platform.system() == "Darwin":
        target = "macosx-amd64"
    elif platform.system() == "Linux" and platform.machine() == "x86_64":
        target = "linux-amd64"
    else:
        raise SystemExit("Specify --solc PATH to a native solc 0.8.24")
    path = SANDBOX / "solc"
    if path.exists():
        data = path.read_bytes()
    else:
        response = requests.get(
            f"https://binaries.soliditylang.org/{target}/solc-{target}-v{VERSION}", timeout=90
        )
        response.raise_for_status()
        data = response.content
    if hashlib.sha256(data).hexdigest() != COMPILERS[target]:
        raise SystemExit("Compiler checksum mismatch")
    if not path.exists():
        path.write_bytes(data)
        path.chmod(0o755)
    return path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--solc", type=Path, help="use an existing solc without downloading")
    args = parser.parse_args()
    SANDBOX.mkdir(exist_ok=True)
    binary = args.solc.resolve() if args.solc else compiler()
    if VERSION not in subprocess.check_output([binary, "--version"], text=True):
        raise SystemExit("Expected solc " + VERSION)
    output = subprocess.check_output(
        [
            binary,
            "--optimize",
            "--optimize-runs",
            "200",
            "--combined-json",
            "abi,bin,metadata",
            "src/Escrow.sol",
        ],
        cwd=ROOT / "contracts",
    )
    c = json.loads(output)["contracts"]["src/Escrow.sol:Escrow"]
    artifact = {
        "abi": c["abi"],
        "bytecode": {"object": "0x" + c["bin"]},
        "metadata": json.loads(c["metadata"]),
    }
    (SANDBOX / "Escrow.json").write_text(json.dumps(artifact))
    print("Built _sandbox/Escrow.json from contracts/src/Escrow.sol")


if __name__ == "__main__":
    main()
