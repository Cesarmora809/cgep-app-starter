#!/usr/bin/env bash
set -euo pipefail

WORKSPACE="${1:?Specify Terraform workspace}"
PLAN="${2:?Specify saved Terraform plan}"
EVIDENCE_DIR="${3:?Specify evidence directory}"

mkdir -p "$EVIDENCE_DIR"

terraform -chdir="$WORKSPACE" show -json "$PLAN" \
  > "$EVIDENCE_DIR/plan.json"

STATUS=0

conftest test "$EVIDENCE_DIR/plan.json" \
  --policy policies \
  --all-namespaces \
  --output json \
  > "$EVIDENCE_DIR/conftest-results.json" || STATUS=$?

if [[ "$STATUS" -ne 0 ]]; then
    echo "policy-gate: FAIL"
    exit "$STATUS"
fi

python3 - "$EVIDENCE_DIR/conftest-results.json" <<'PY'
import json
import sys

with open(sys.argv[1]) as f:
    results = json.load(f)

expected = {
    "compliance.cmmc.s3_encryption",
    "compliance.cmmc.dynamodb_encryption",
    "compliance.cmmc.s3_tls",
    "compliance.cmmc.lambda_vpc",
    "compliance.cmmc.iam_least_privilege"
}

passed = {
    r["namespace"] for r in results
    if r.get("successes", 0) > 0
    and not r.get("failures")
    and not r.get("exceptions")
}

assert expected == passed, "Missing or unsuccessful policy evaluation."

print("PASS: All five required policy namespaces evaluated.")
PY

echo "policy-gate: PASS"
