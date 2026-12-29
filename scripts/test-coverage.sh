#!/usr/bin/env bash
# Run each test program under kcov and merge the results.
# Fails when a test fails, and when nothing was measured.
set -euo pipefail

programs="${1:?usage: test-coverage.sh PROGRAM_DIR REPORT_DIR}"
report="${2:?usage: test-coverage.sh PROGRAM_DIR REPORT_DIR}"
source_dir="$(pwd -P)/src"

rm -rf "$report"
mkdir -p "$report/parts"
failed=()
ran=0
for program in "$programs"/*; do
  [[ -f "$program" && -x "$program" ]] || continue
  name="$(basename "$program")"
  ran=$((ran + 1))
  if timeout 600 kcov --include-path="$source_dir" "$report/parts/$name" "$program" > "$report/$name.log" 2>&1; then
    echo "pass $name"
  else
    echo "FAIL $name (exit $?)"
    tail -n 40 "$report/$name.log"
    failed+=("$name")
  fi
done

(( ran > 0 )) || { echo "No test programs in $programs" >&2; exit 1; }
(( ${#failed[@]} == 0 )) || { echo "Failed: ${failed[*]}" >&2; exit 1; }

kcov --merge "$report/merged" "$report"/parts/*
python3 - "$report/merged" <<'PY'
import json, pathlib, sys
found = sorted(pathlib.Path(sys.argv[1]).glob('kcov-merged/coverage.json'))
result = json.loads(found[0].read_text()) if found else {}
covered, total = int(result.get('covered_lines', 0)), int(result.get('total_lines', 0))
if not covered or not total:
    raise SystemExit('No source lines were measured')
print(f"{covered} of {total} lines covered ({100 * covered / total:.1f}%) in {len(result.get('files', []))} files")
PY
