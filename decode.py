"""Read the CI provider's OIDC token response (JSON) from stdin and print
the decoded claims. Only the payload is printed, never the raw token."""

import base64
import json
import sys

raw = sys.stdin.read()
try:
    response = json.loads(raw)
    token = response.get("value") or response["oidcToken"]  # GitHub / Azure
except (ValueError, KeyError):
    sys.exit(f"no token in response:\n{raw}")

payload = token.split(".")[1]
payload += "=" * (-len(payload) % 4)
print(json.dumps(json.loads(base64.urlsafe_b64decode(payload)), indent=2))
