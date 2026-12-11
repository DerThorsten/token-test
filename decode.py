"""Read the CI provider's OIDC token response (JSON) from stdin, print the
claims and verify the token against the issuer's published signing keys.
The raw token is never printed."""

import json
import sys
import urllib.request

import jwt

GITHUB = "https://token.actions.githubusercontent.com"
AZURE = "https://vstoken.dev.azure.com/"

raw = sys.stdin.read()
try:
    response = json.loads(raw)
    token = response.get("value") or response["oidcToken"]  # GitHub / Azure
except (ValueError, KeyError):
    sys.exit(f"no token in response:\n{raw}")

claims = jwt.decode(token, options={"verify_signature": False})
print(json.dumps(claims, indent=2))
print("header:", json.dumps(jwt.get_unverified_header(token)))

issuer = claims["iss"]
if issuer != GITHUB and not issuer.startswith(AZURE):
    sys.exit(f"unexpected issuer: {issuer}")
with urllib.request.urlopen(issuer + "/.well-known/openid-configuration") as f:
    jwks_uri = json.load(f)["jwks_uri"]
print("jwks_uri:", jwks_uri)

key = jwt.PyJWKClient(jwks_uri).get_signing_key_from_jwt(token)
jwt.decode(token, key.key, algorithms=["RS256"], audience=claims["aud"], issuer=issuer)
print("verified: signature, issuer, audience, expiry")
