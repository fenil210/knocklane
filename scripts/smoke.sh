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
import threading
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

def start(node, peer, processes, stdout=None):
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    log = root / f"{node}.jsonl"
    with log.open("w") as out, (root / f"{node}.err").open("w") as err:
        p = sp.Popen([binary, "serve", *identity(node, peer), "-listen", f"127.0.0.1:{port}"],
                     stdout=out if stdout is None else stdout, stderr=err)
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

def post(endpoint, body):
    return sp.run(["curl", "--silent", "--show-error", "--max-time", "5",
                   "--cert", root / "alice.crt", "--key", root / "alice.key",
                   "--cacert", root / "bob.crt", "-H", "Content-Type: application/json",
                   "-o", "/dev/null", "-w", "%{http_code}", "--data-binary", "@-",
                   endpoint + "/v0/messages"], input=body, capture_output=True,
                  text=True, check=True).stdout

def check_slow_consumer(processes):
    # Keep the real stdout pipe unread until the receiver refuses a send.
    read_fd, write_fd = os.pipe()
    with os.fdopen(read_fd) as reader:
        with os.fdopen(write_fd, "w") as writer:
            endpoint, _ = start("bob", "alice", processes, stdout=writer)
        accepted = []
        for n in range(128):
            message = {"id": f"{n:032x}", "text": str(n).ljust(8192, "x")}
            status = post(endpoint, json.dumps(message))
            if status == "503":
                break
            assert status == "202", status
            accepted.append(message)
        else:
            raise AssertionError("receiver did not report backpressure")
        assert accepted, "receiver refused every send"

        def receive(expected):
            received = []
            drain = threading.Thread(
                target=lambda: received.extend(reader.readline() for _ in expected),
                daemon=True,
            )
            drain.start()
            drain.join(timeout=5)
            if drain.is_alive():
                processes[-1].terminate()
                raise AssertionError("accepted messages did not drain")
            assert [json.loads(line) for line in received] == expected

        receive(accepted)
        assert post(endpoint, json.dumps(message)) == "202"
        receive([message])
        print(f"PASS: {len(accepted)} accepted messages drained; send recovered after HTTP 503")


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

    assert post(bob, '{"id":"bad","text":"ignored"}') == "400"
    over_text_limit = json.dumps({"id": "00112233445566778899aabbccddeeff", "text": "x"*8193})
    assert post(bob, over_text_limit) == "400"
    assert post(bob, "x"*53249) == "413"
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
    check_slow_consumer(processes)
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
