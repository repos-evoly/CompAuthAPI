"""Provision only ignored, environment-specific local configuration. Never print secrets."""
import argparse
import re
import secrets
import subprocess
from pathlib import Path

parser = argparse.ArgumentParser()
parser.add_argument("environment", choices=("Development", "Staging", "Production"))
env = parser.parse_args().environment
root = Path(__file__).resolve().parents[2]
servers = ("CompAuthAPI/CompAuthApi", "CompGateApi/CompGateApi", "compgate-mobile-api/CompGate.Mobile.Api")
web = root / "compgateway2" / f".env.browser-proof.{env.lower()}.local"
key = secrets.token_hex(32)
updates = {}
for path in [web, *(root / folder / f"appsettings.{env}.json" for folder in servers)]:
    if path.is_symlink() or subprocess.run(["git", "check-ignore", "-q", path.name], cwd=path.parent).returncode:
        raise SystemExit(f"Refusing to write to {path}")
    if path == web:
        if path.exists():
            raise SystemExit(f"Already provisioned: {path}")
        updates[path] = f"CG_WEB_PROOF_KEY={key}\n".encode()
        continue
    raw = path.read_bytes()
    text = raw.decode("utf-8-sig")
    if not text.lstrip().startswith("{") or re.search(r'"BrowserProof"\s*:', text, re.I):
        raise SystemExit(f"Check existing configuration in {path}")
    start = text.index("{") + 1
    newline = "\r\n" if "\r\n" in text else "\n"
    field = '  "BrowserProof": { "RelayKey": "' + key + '" }'
    if not text[start:].lstrip().startswith("}"):
        field += ","
    text = text[:start] + newline + field + text[start:]
    updates[path] = text.encode("utf-8-sig" if raw.startswith(b"\xef\xbb\xbf") else "utf-8")

for path, data in updates.items():
    path.write_bytes(data)
print(f"{env}: provisioned three API settings and {web.name} for server runtime only.")
