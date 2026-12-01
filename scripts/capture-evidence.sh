#!/usr/bin/env bash
set -euo pipefail

EVIDENCE_DIR="${1:?Specify evidence directory}"
RUN_ID="${2:?Specify run ID}"
ATTEMPT="${3:?Specify run attempt}"
OUTPUT_DIR="${4:?Specify output directory}"
APPLY_STATUS="${5:?Specify apply status}"

[[ "$RUN_ID" =~ ^[0-9]+$ ]]
[[ "$ATTEMPT" =~ ^[0-9]+$ ]]

test -s "$EVIDENCE_DIR/plan.json"
test -s "$EVIDENCE_DIR/conftest-results.json"

mkdir -p "$OUTPUT_DIR"

SHA=$(git rev-parse HEAD)
CAPTURED_AT=$(date -u +%Y-%m-%dT%H:%M:%SZ)

git log -1 --pretty=full > "$EVIDENCE_DIR/commit.txt"

terraform version > "$EVIDENCE_DIR/terraform-version.txt"
conftest --version > "$EVIDENCE_DIR/conftest-version.txt"

printf '%s\n' "$APPLY_STATUS" \
  > "$EVIDENCE_DIR/apply-status.txt"

if [[ "$APPLY_STATUS" == "success" ]]; then
    terraform -chdir=terraform state pull \
      > "$EVIDENCE_DIR/state.json"

    test -s "$EVIDENCE_DIR/state.json"
fi

python3 - "$EVIDENCE_DIR" "$RUN_ID" "$ATTEMPT" \
  "$SHA" "$CAPTURED_AT" <<'PY'
import hashlib
import json
import sys
from pathlib import Path

directory = Path(sys.argv[1])

manifest = {
    "run_id": sys.argv[2],
    "run_attempt": sys.argv[3],
    "commit": sys.argv[4],
    "captured_at_utc": sys.argv[5],
    "primary_framework": "CMMC Level 2",
    "files": []
}

for path in sorted(directory.iterdir()):
    if path.is_file() and path.name != "manifest.json":
        data = path.read_bytes()
        manifest["files"].append({
            "filename": path.name,
            "sha256": hashlib.sha256(data).hexdigest(),
            "size": len(data)
        })

(directory / "manifest.json").write_text(
    json.dumps(manifest, indent=2) + "\n"
)
PY

BUNDLE="$OUTPUT_DIR/evidence-${RUN_ID}-${ATTEMPT}-${SHA}.tar.gz"

tar -czf "$BUNDLE" -C "$EVIDENCE_DIR" .

sha256sum "$BUNDLE" | awk '{print $1}' \
  > "${BUNDLE}.sha256"

echo "Evidence bundle created: $BUNDLE"
echo "SHA-256: $(cat "${BUNDLE}.sha256")"
