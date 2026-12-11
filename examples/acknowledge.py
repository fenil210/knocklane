"""Read one local inbox event and acknowledge an original message."""

import json
import subprocess
import sys

if len(sys.argv) != 6:
    sys.exit("usage: acknowledge.py KNOCKLANE PEER_URL CERT KEY PEER_CERT")

binary, url, cert, key, peer = sys.argv[1:]
line = sys.stdin.readline()
if not line:
    sys.exit("no inbox message")
message = json.loads(line)
if message.get("reply_to"):
    sys.exit("will not acknowledge a reply")

# Never send inbox text to a shell, model, tool, or network endpoint.
result = subprocess.run(
    [binary, "send", "-to", url, "-cert", cert, "-key", key, "-peer", peer,
     f"-reply-to={message['id']}"],
    input="Received.",
    text=True,
    timeout=8,
)
sys.exit(result.returncode)
