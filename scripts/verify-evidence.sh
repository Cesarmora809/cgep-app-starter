#!/usr/bin/env bash
set -euo pipefail

RUN_ID="${1:?Specify GitHub run ID}"
ATTEMPT="${2:-1}"
VAULT="${EVIDENCE_VAULT:-acme-health-intake-evidence-81392a4e}"

[[ "$RUN_ID" =~ ^[0-9]+$ ]]
[[ "$ATTEMPT" =~ ^[0-9]+$ ]]

WORK=$(mktemp -d)
trap 'rm -rf -- "$WORK"' EXIT

PREFIX="runs/${RUN_ID}/${ATTEMPT}"

aws s3 cp \
  "s3://${VAULT}/${PREFIX}/receipt.json" \
  "$WORK/receipt.json" --only-show-errors

BUNDLE=$(python3 - "$WORK/receipt.json" <<'PY'
import json
import sys
import re

with open(sys.argv[1]) as f:
    receipt = json.load(f)

name = receipt["bundle"]

assert re.fullmatch(
    r"evidence-[0-9]+-[0-9]+-[a-f0-9]{40}\.tar\.gz",
    name
)

print(name)
PY
)

for FILE in "$BUNDLE" "${BUNDLE}.sha256" "${BUNDLE}.sig.bundle"; do
    VERSION=$(python3 - "$WORK/receipt.json" "$FILE" <<'PY'
import json
import sys

with open(sys.argv[1]) as f:
    receipt = json.load(f)

print(receipt["versions"][sys.argv[2]])
PY
)

    aws s3api get-object \
      --bucket "$VAULT" \
      --key "${PREFIX}/${FILE}" \
      --version-id "$VERSION" \
      "$WORK/$FILE" > /dev/null
done

echo "===== VERIFY SHA-256 ====="

EXPECTED=$(cat "$WORK/${BUNDLE}.sha256")
ACTUAL=$(sha256sum "$WORK/$BUNDLE" | awk '{print $1}')

test "$EXPECTED" = "$ACTUAL"

echo "PASS: SHA-256 integrity verified."

echo "===== VERIFY COSIGN SIGNATURE ====="

cosign verify-blob \
  --bundle "$WORK/${BUNDLE}.sig.bundle" \
  --certificate-identity-regexp \
  '^https://github\.com/Cesarmora809/cgep-app-starter/\.github/workflows/grc-gate\.yml@refs/(heads/main|pull/[0-9]+/merge)$' \
  --certificate-oidc-issuer \
  'https://token.actions.githubusercontent.com' \
  "$WORK/$BUNDLE"

echo "===== VERIFY EVIDENCE MANIFEST ====="

python3 - "$WORK/$BUNDLE" "$RUN_ID" "$ATTEMPT" <<'PY'
import hashlib
import json
import sys
import tarfile

with tarfile.open(sys.argv[1], "r:gz") as archive:
    manifest = json.load(
        archive.extractfile("./manifest.json")
    )

    assert manifest["run_id"] == sys.argv[2]
    assert manifest["run_attempt"] == sys.argv[3]
    assert manifest["primary_framework"] == "CMMC Level 2"

    for entry in manifest["files"]:
        data = archive.extractfile(
            "./" + entry["filename"]
        ).read()

        assert len(data) == entry["size"]
        assert hashlib.sha256(data).hexdigest() == entry["sha256"]

print("PASS: Evidence manifest verified.")
PY

echo "===== VERIFY OBJECT LOCK ====="

for FILE in "$BUNDLE" "${BUNDLE}.sha256" "${BUNDLE}.sig.bundle"; do
    VERSION=$(python3 - "$WORK/receipt.json" "$FILE" <<'PY'
import json
import sys

with open(sys.argv[1]) as f:
    receipt = json.load(f)

print(receipt["versions"][sys.argv[2]])
PY
)

    aws s3api get-object-retention \
      --bucket "$VAULT" \
      --key "${PREFIX}/${FILE}" \
      --version-id "$VERSION" \
      --output json > "$WORK/retention.json"

    python3 - "$WORK/retention.json" <<'PY'
import json
import sys
from datetime import datetime, timezone

with open(sys.argv[1]) as f:
    retention = json.load(f)["Retention"]

assert retention["Mode"] == "GOVERNANCE"

expires = datetime.fromisoformat(
    retention["RetainUntilDate"].replace("Z", "+00:00")
)

assert expires > datetime.now(timezone.utc)

print("PASS: Object Lock active until", expires)
PY
done

echo "CHAIN INTACT for run ${RUN_ID}, attempt ${ATTEMPT}"
