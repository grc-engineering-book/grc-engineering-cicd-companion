#!/usr/bin/env python3
"""Show the header and claims inside a JSON Web Token.

Usage:
    python3 decode_jwt.py < token.txt

This script DOES NOT verify the signature. Use it only to inspect a token
you already hold, for learning or troubleshooting. Never trust claims from a
token you have not verified with the issuer's key.

Reads the token from standard input so it does not appear in shell history.
"""
import base64
import json
import sys


def b64url_decode(segment):
    """Decode one base64url segment, adding the padding JWTs leave off."""
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + padding)


def decode(token):
    parts = token.strip().split(".")
    if len(parts) != 3:
        raise ValueError("a JWT has three dot-separated parts")
    header = json.loads(b64url_decode(parts[0]))
    claims = json.loads(b64url_decode(parts[1]))
    return header, claims


def main():
    token = sys.stdin.read()
    try:
        header, claims = decode(token)
    except (ValueError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print("HEADER")
    print(json.dumps(header, indent=2))
    print("CLAIMS (signature NOT verified)")
    print(json.dumps(claims, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
