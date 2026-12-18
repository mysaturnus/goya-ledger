import base64
import json
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

HOME = Path("/opt/goya-receipt-probe")
MAX_AGE_SECS = 26 * 3600
MIN_REMAINING_SECS = 5 * 24 * 3600


def log(event, **fields):
    print(json.dumps({"event": event, **fields}), flush=True)


def segment(token, index):
    part = token.split(".")[index]
    return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))


def freshness_failures(header, payload, now):
    failures = []
    if header.get("typ") != "statuslist+jwt" or header.get("alg") != "ES256":
        failures.append(f"header is typ {header.get('typ')} alg {header.get('alg')}")
    iat, exp = payload.get("iat"), payload.get("exp")
    if not isinstance(iat, int) or now - iat >= MAX_AGE_SECS:
        failures.append(f"iat {iat} is not within {MAX_AGE_SECS} s of now {now}")
    if not isinstance(exp, int) or exp - now <= MIN_REMAINING_SECS:
        failures.append(f"exp {exp} leaves no more than {MIN_REMAINING_SECS} s after now {now}")
    return failures


def main():
    url = sys.argv[1] if len(sys.argv) > 1 else (HOME / "status_list_url").read_text().strip()
    with urllib.request.urlopen(url, timeout=30) as response:
        token = response.read().decode().strip()
    header, payload, now = segment(token, 0), segment(token, 1), int(time.time())
    failures = freshness_failures(header, payload, now)
    if failures:
        log("status_list_stale", url=url, iat=payload.get("iat"), exp=payload.get("exp"), failures=failures)
        sys.exit(1)
    subprocess.run(["/snap/bin/aws", "cloudwatch", "put-metric-data", "--region", "us-east-1", "--namespace", "Goya",
                    "--metric-name", "IssuerStatusListFresh", "--value", "1"], check=True)
    log("status_list_fresh", url=url, age_secs=now - payload["iat"], remaining_secs=payload["exp"] - now)


if __name__ == "__main__":
    main()
