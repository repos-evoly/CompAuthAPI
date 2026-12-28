"""Generate an isolated signing key in ignored local appsettings. Requires Python cryptography."""
import argparse
import json
import re
import subprocess
from pathlib import Path
from cryptography.hazmat.primitives import serialization as fmt
from cryptography.hazmat.primitives.asymmetric import rsa

parser = argparse.ArgumentParser()
parser.add_argument("environment", choices=["Development", "Staging", "Production"])
parser.add_argument("--gate", type=Path, default=Path(__file__).resolve().parents[2] / "CompGateApi" / "CompGateApi")
args = parser.parse_args()
auth = Path(__file__).resolve().parents[1] / "CompAuthApi"
name = f"appsettings.{args.environment}.json"
key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
pair = {
    auth / name: ("PrivateKeyPem", key.private_bytes(fmt.Encoding.PEM, fmt.PrivateFormat.PKCS8, fmt.NoEncryption())),
    args.gate / name: ("PublicKeyPem", key.public_key().public_bytes(fmt.Encoding.PEM, fmt.PublicFormat.SubjectPublicKeyInfo)),
}
changes = {}
for path, (field, value) in pair.items():
    if subprocess.run(["git", "check-ignore", "-q", path.name], cwd=path.parent).returncode:
        raise SystemExit(f"Refusing to place credentials in a non-ignored file: {path}")
    original = path.read_bytes() if path.exists() else b"{}"
    text = original.decode("utf-8-sig")
    match = re.search(r'"Jwt"\s*:\s*\{', text, re.I)
    if match and re.search(r'"(?:Private|Public)KeyPem"\s*:', text[match.end():].split("}", 1)[0], re.I):
        raise SystemExit(f"Key already provisioned. Will not overwrite {path}")
    item = json.dumps(field) + ": " + json.dumps(value.decode("ascii"))
    if match:
        index = match.end()
    else:
        index = text.index("{") + 1
        item = '"Jwt": {' + item + '}'
    comma = "" if text[index:].lstrip().startswith("}") else ","
    updated = text[:index] + "\n    " + item + comma + text[index:]
    changes[path] = updated.encode("utf-8-sig" if original.startswith(b"\xef\xbb\xbf") else "utf-8")
for path, data in changes.items():
    path.write_bytes(data)
print(f"{args.environment} appsettings provisioned. Keep these files private.")
