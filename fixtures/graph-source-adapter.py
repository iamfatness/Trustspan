"""Sign and submit a v1 graph snapshot with Python and OpenSSL."""

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import ssl
import subprocess
import sys
from tempfile import TemporaryDirectory
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, HTTPSHandler, Request, build_opener


EVIDENCE_LIMIT = 512 * 1024
IDENTIFIER = re.compile(r"[a-z][a-z0-9-]{0,62}")
ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")


def read_limited(stream):
    data = stream.read(EVIDENCE_LIMIT + 1)
    if len(data) > EVIDENCE_LIMIT:
        raise ValueError("Graph evidence exceeds the coordinator request limit")
    return data


def base64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=")


def workflow_id(snapshot):
    value = json.loads(snapshot.decode("utf-8"))
    if not isinstance(value, dict) or value.get("kind") != "trust-graph-source" or value.get("schemaVersion") != 1:
        raise ValueError("Supply a v1 graph source snapshot")
    workflow = value.get("workflow")
    if not isinstance(workflow, str) or not IDENTIFIER.fullmatch(workflow):
        raise ValueError("Supply the enrolled workflow ID")
    return workflow


def openssl(*args):
    result = subprocess.run(["openssl", *args], stdin=subprocess.DEVNULL, capture_output=True, timeout=10, check=False)
    if result.returncode:
        raise ValueError("OpenSSL could not use the supplied Ed25519 signing key")
    return result.stdout


def sign_snapshot(snapshot_file, key_file):
    with snapshot_file.open("rb") as stream:
        snapshot = read_limited(stream)
    workflow_id(snapshot)
    public_key = openssl("pkey", "-in", str(key_file), "-pubout", "-outform", "DER")
    if len(public_key) != len(ED25519_SPKI_PREFIX) + 32 or not public_key.startswith(ED25519_SPKI_PREFIX):
        raise ValueError("Signing requires an Ed25519 private key")
    header = {"alg": "EdDSA", "typ": "trustspan-trust-graph-source+jws", "kid": hashlib.sha256(public_key).hexdigest()}
    protected = base64url(json.dumps(header, separators=(",", ":")).encode("ascii"))
    payload = base64url(snapshot)
    with TemporaryDirectory(prefix="trustspan-graph-") as directory:
        message = Path(directory) / "message"
        message.write_bytes(protected + b"." + payload)
        signature = openssl("pkeyutl", "-sign", "-rawin", "-inkey", str(key_file), "-in", str(message))
    envelope = {"protected": protected.decode("ascii"), "payload": payload.decode("ascii"),
                "signature": base64url(signature).decode("ascii")}
    encoded = json.dumps(envelope, separators=(",", ":")).encode("ascii") + b"\n"
    if len(encoded) > EVIDENCE_LIMIT:
        raise ValueError("Signed envelope exceeds the coordinator request limit")
    return encoded


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, request, response, code, message, headers, new_url):
        return None


def submit_envelope(envelope_file, origin, target, token_env, ca_file):
    url = urlsplit(origin)
    loopback = url.scheme == "http" and url.hostname == "127.0.0.1"
    if (not url.hostname or not (url.scheme == "https" or loopback) or url.username is not None or
            url.password is not None or url.path not in ("", "/") or url.query or url.fragment or
            not re.fullmatch(r"[!-~]+", origin) or any(char in origin for char in "\\?#")):
        raise ValueError("Use a coordinator HTTPS origin or loopback HTTP")
    if not IDENTIFIER.fullmatch(target):
        raise ValueError("Supply the enrolled target ID")
    if not re.fullmatch(r"[A-Z][A-Z0-9_]{1,100}", token_env):
        raise ValueError("Supply the name of the collector credential variable")
    token = os.environ.get(token_env, "")
    if not re.fullmatch(r"[!-~]+", token):
        raise ValueError("Collector credential unavailable")
    with envelope_file.open("rb") as stream:
        encoded = read_limited(stream)
    envelope = json.loads(encoded)
    if (not isinstance(envelope, dict) or set(envelope) != {"protected", "payload", "signature"} or
            not all(isinstance(item, str) and re.fullmatch(r"[A-Za-z0-9_-]+", item) for item in envelope.values())):
        raise ValueError("Supply a signed graph source envelope")
    payload = envelope["payload"]
    workflow = workflow_id(base64.b64decode(payload + "=" * (-len(payload) % 4), altchars=b"-_", validate=True))
    endpoint = f"{url.scheme}://{url.netloc}/api/v1/trust-workflows/{target}/{workflow}/graph-source"
    opener = build_opener(HTTPSHandler(context=ssl.create_default_context(cafile=ca_file)), NoRedirect())
    request = Request(endpoint, data=encoded, method="POST",
                      headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
    with opener.open(request, timeout=10) as response:
        result = read_limited(response)
    receipt = json.loads(result)
    if (not isinstance(receipt, dict) or receipt.get("disposition") not in ("applied", "duplicate", "older") or
            receipt.get("applied") is not (receipt["disposition"] == "applied") or not isinstance(receipt.get("receipt"), dict)):
        raise ValueError("Coordinator did not return a signed graph ingestion result")
    return result if result.endswith(b"\n") else result + b"\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    sign = commands.add_parser("sign")
    sign.add_argument("snapshot", type=Path)
    sign.add_argument("key", type=Path)
    submit = commands.add_parser("submit")
    submit.add_argument("envelope", type=Path)
    submit.add_argument("--origin", required=True)
    submit.add_argument("--target", required=True)
    submit.add_argument("--token-env", required=True)
    submit.add_argument("--ca", type=Path)
    args = parser.parse_args()
    try:
        result = (sign_snapshot(args.snapshot, args.key) if args.command == "sign" else
                  submit_envelope(args.envelope, args.origin, args.target, args.token_env, args.ca))
        sys.stdout.buffer.write(result)
    except HTTPError as exc:
        parser.exit(2, f"Coordinator rejected the graph snapshot with HTTP {exc.code}\n")
    except (ValueError, OSError, URLError, subprocess.TimeoutExpired) as exc:
        parser.exit(2, f"{exc}\n")


if __name__ == "__main__":
    main()
