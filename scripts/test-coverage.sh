#!/usr/bin/env bash
# Run each test program under kcov and merge the results.
# Fails when a test fails, and when too little of the source was measured to
# trust the figure. Build the programs with -Dtest-llvm=true: kcov cannot read
# the line tables Zig's own x86-64 backend writes, and reports almost nothing.
set -euo pipefail

programs="${1:?usage: test-coverage.sh PROGRAM_DIR REPORT_DIR}"
report="${2:?usage: test-coverage.sh PROGRAM_DIR REPORT_DIR}"
source_dir="$(pwd -P)/src"

[[ ! -e "$report" ]] || { echo "$report already exists; choose a new report directory" >&2; exit 1; }
mkdir -p "$report/parts"
failed=()

# Lines covered in one report, as "covered/total lines in N files".
measured() {
  python3 - "$1" <<'PY'
import json, pathlib, sys
results = [json.loads(path.read_text()) for path in pathlib.Path(sys.argv[1]).glob('*/coverage.json') if not path.parent.is_symlink()]
print('{}/{} lines in {} files'.format(*(sum(int(r.get(key, 0)) for r in results) for key in ('covered_lines', 'total_lines')),
                                        sum(len(r.get('files', [])) for r in results)))
PY
}

ran=0
for program in "$programs"/*; do
  [[ -f "$program" && -x "$program" ]] || continue
  name="$(basename "$program")"
  ran=$((ran + 1))
  if timeout 600 kcov --include-path="$source_dir" "$report/parts/$name" "$program" > "$report/$name.log" 2>&1; then
    echo "pass $name ($(measured "$report/parts/$name"))"
  else
    echo "FAIL $name (exit $?)"
    tail -n 40 "$report/$name.log"
    failed+=("$name")
  fi
done

(( ran > 0 )) || { echo "No test programs in $programs" >&2; exit 1; }
(( ${#failed[@]} == 0 )) || { echo "Failed: ${failed[*]}" >&2; exit 1; }

kcov --merge "$report/merged" "$report"/parts/*
python3 - "$report/merged" "$source_dir" <<'PY'
import json, pathlib, sys
found = sorted(pathlib.Path(sys.argv[1]).glob('kcov-merged/coverage.json'))
result = json.loads(found[0].read_text()) if found else {}
covered, total = int(result.get('covered_lines', 0)), int(result.get('total_lines', 0))
files = len(result.get('files', []))
# Zig compiles only what the tests reach, so some files are never measured.
sources = len(list(pathlib.Path(sys.argv[2]).rglob('*.zig')))
if not covered or not total or files < sources / 4:
    raise SystemExit(f'Only {files} of {sources} source files were measured')
print(f"{covered} of {total} lines covered ({100 * covered / total:.1f}%) in {files} of {sources} source files")
PY
