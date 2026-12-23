#!/usr/bin/env bash
# Scan every lab target and score it. Requires the containers from
# docker-compose.yml to be running and a release build of vane.
#   docker compose -f bench/docker-compose.yml up -d
#   cargo build --release
#   bench/run.sh
set -euo pipefail
cd "$(dirname "$0")/.."
VANE=${VANE:-./target/release/vane}
OUT=${OUT:-bench/results}
mkdir -p "$OUT"
status=0
for exp in bench/expected/*.toml; do
  name=$(basename "$exp" .toml)
  target=$(python3 -c "import tomllib,sys;print(tomllib.load(open(sys.argv[1],'rb'))['target'])" "$exp")
  preset=$(python3 -c "import tomllib,sys;d=tomllib.load(open(sys.argv[1],'rb'));p=d.get('preset','medium');print(p if not p.endswith('.toml') else 'bench/'+p)" "$exp")
  openapi=$(python3 -c "import tomllib,sys;print(tomllib.load(open(sys.argv[1],'rb')).get('openapi',''))" "$exp")
  args=(scan "$target" --preset "$preset" --out "$OUT/$name")
  if [[ -n "$openapi" ]]; then
    curl -fsS "$openapi" -o "$OUT/$name-openapi.json"
    args+=(--openapi "$OUT/$name-openapi.json")
  fi
  echo "== $name: ${args[*]}"
  start=$(date +%s)
  "$VANE" "${args[@]}" || true
  echo "duration: $(( $(date +%s) - start ))s"
  python3 bench/score.py "$exp" "$OUT/$name.json" --markdown | tee "$OUT/$name-score.md" || status=1
done
exit $status
