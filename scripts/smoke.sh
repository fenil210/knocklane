#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
go build -o "$tmp/knocklane" ./cmd/knocklane
python3 - "$tmp" <<'PY'
import json
import os
from pathlib import Path
import socket
import subprocess as sp
import sys
import time

root = Path(sys.argv[1])
binary = root / "knocklane"
os.umask(0o077)

for node in ("alice", "bob", "stranger"):
    sp.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
            "ec_paramgen_curve:P-256", "-nodes", "-days", "1", "-subj",
            f"/CN={node}", "-addext", "subjectAltName=IP:127.0.0.1",
            "-addext", "basicConstraints=critical,CA:FALSE",
            "-addext", "extendedKeyUsage=serverAuth,clientAuth",
            "-keyout", root / f"{node}.key", "-out", root / f"{node}.crt"],
           check=True, stdout=sp.DEVNULL, stderr=sp.PIPE)

def identity(node, peer):
    return ["-cert", root / f"{node}.crt", "-key", root / f"{node}.key",
            "-peer", root / f"{peer}.crt"]

def start(node, peer, processes):
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    log = root / f"{node}.jsonl"
    with log.open("w") as out, (root / f"{node}.err").open("w") as err:
        p = sp.Popen([binary, "serve", *identity(node, peer), "-listen", f"127.0.0.1:{port}"],
                     stdout=out, stderr=err)
    processes.append(p)
    for _ in range(100):
        if p.poll() is not None:
            raise RuntimeError((root / f"{node}.err").read_text())
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.15):
                return f"https://127.0.0.1:{port}", log
        except OSError:
            time.sleep(0.02)
    raise RuntimeError(f"{node} not listening")

def send(node, peer, endpoint, text, *rest):
    return sp.run([binary, "send", *identity(node, peer), "-to", endpoint, *rest],
                  input=text, capture_output=True, text=True, timeout=8)

def only_message(log):
    for _ in range(100):
        items = log.read_text().splitlines()
        if items:
            assert len(items) == 1, items
            return json.loads(items[0])
        time.sleep(0.02)
    raise AssertionError(f"no message in {log}")

processes = []
try:
    alice, a_log = start("alice", "bob", processes)
    bob, b_log = start("bob", "alice", processes)

    result = send("alice", "bob", bob, "Release handoff ready.")
    result.check_returncode()
    first = result.stdout.strip()
    assert only_message(b_log) == {"id": first, "text": "Release handoff ready."}

    with b_log.open() as inbox:
        result = sp.run([sys.executable, "examples/acknowledge.py", binary, alice,
                         root / "bob.crt", root / "bob.key", root / "alice.crt"],
                        stdin=inbox, capture_output=True, text=True, timeout=10)
    result.check_returncode()
    assert only_message(a_log) == {"id": result.stdout.strip(), "reply_to": first, "text": "Received."}, "reply lost its correlation or changed text"

    stranger = send("stranger", "bob", bob, "Unpaired message.")
    assert stranger.returncode and not stranger.stdout, stranger
    wrong = send("alice", "stranger", bob, "Wrong receiver.")
    assert wrong.returncode and not wrong.stdout, wrong

    base = ["curl", "--silent", "--show-error", "--max-time", "5", "--cert", root / "alice.crt",
            "--key", root / "alice.key", "--cacert", root / "bob.crt", "-H",
            "Content-Type: application/json", "-o", "/dev/null", "-w", "%{http_code}", bob+"/v0/messages"]
    invalid = sp.run([*base, "--data-binary", '{"id":"bad","text":"ignored"}'],
                     capture_output=True, text=True, check=True)
    assert invalid.stdout == "400", invalid
    over_text_limit = json.dumps({"id": "00112233445566778899aabbccddeeff", "text": "x"*8193})
    limit = sp.run([*base, "--data-binary", "@-"], input=over_text_limit,
                   capture_output=True, text=True, check=True)
    assert limit.stdout == "400", limit
    large = sp.run([*base, "--data-binary", "@-"], input="x"*53249,
                   capture_output=True, text=True, check=True)
    assert large.stdout == "413", large
    only_message(a_log)
    only_message(b_log)
    processes[1].terminate()
    processes[1].wait(timeout=2)
    bob, new_log = start("bob", "stranger", processes)
    removed = send("alice", "bob", bob, "Formerly paired.")
    assert removed.returncode and not removed.stdout, removed
    result = send("stranger", "bob", bob, "Newly paired.")
    result.check_returncode()
    assert only_message(new_log)["text"] == "Newly paired."
    print("PASS: two peers, adapter reply correlation, both certificate checks, message bounds, pairing change after restart")
finally:
    for process in processes:
        process.terminate()
    for process in processes:
        try:
            process.wait(timeout=2)
        except sp.TimeoutExpired:
            process.kill()
            process.wait(timeout=2)
PY
