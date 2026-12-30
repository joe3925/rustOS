set -euo pipefail

baseline_cache="$(mktemp -d "$RUNNER_TEMP/leeward-baselines-$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT.XXXXXX")"
trap 'rm -rf -- "$baseline_cache"' EXIT
mkdir -p "$baseline_cache" target/bench

list_runs() {
  local branch="$1"
  local status="$2"
  local encoded_branch
  encoded_branch="$(jq -rn --arg value "$branch" '$value | @uri')"
  local query="repos/${GITHUB_REPOSITORY}/actions/workflows/kernel-benchmarks.yml/runs?branch=${encoded_branch}&status=${status}&per_page=50"
  gh api --paginate "$query"
}

echo "trusted_available=false" >> "$GITHUB_OUTPUT"
trusted_candidates="$baseline_cache/trusted-candidates.txt"
for baseline_branch in "$BENCH_BRANCH" "$DEFAULT_BRANCH"; do
  best_acceptance=0
  best_dir=""
  list_runs "$baseline_branch" completed |
    jq -r '.workflow_runs[].id' > "$trusted_candidates"
  while read -r run_id; do
    [[ "$run_id" == "$GITHUB_RUN_ID" ]] && continue
    run_dir="$baseline_cache/trusted-${run_id}"
    mkdir -p "$run_dir"
    if ! gh run download "$run_id" \
      --name kernel-benchmark-anchor \
      --dir "$run_dir"; then
      rm -rf -- "$run_dir"
      continue
    fi

    manifest="$run_dir/manifest.json"
    baseline_commit="$(jq -r '.commit // empty' "$manifest" 2>/dev/null || true)"
    if python3 .github/scripts/benchmark-artifacts.py validate-anchor "$run_dir" "$baseline_commit" --branch "$baseline_branch"; then
      if [[ -z "$baseline_commit" ]] || ! git merge-base --is-ancestor "$baseline_commit" "$GITHUB_SHA"; then
        rm -rf -- "$run_dir"
        continue
      fi
      acceptance="$(jq -r '.accepted_by_run' "$manifest")"
      if [[ "$acceptance" =~ ^[0-9]+$ ]] && (( acceptance > best_acceptance )); then
        if [[ -n "$best_dir" ]]; then
          rm -rf -- "$best_dir"
        fi
        best_acceptance="$acceptance"
        best_dir="$run_dir"
      fi
    fi
    if [[ "$run_dir" != "$best_dir" ]]; then
      rm -rf -- "$run_dir"
    fi
  done < "$trusted_candidates"
  if [[ -n "$best_dir" ]]; then
    mkdir -p target/bench/anchor target/bench/trusted
    cp -r "$best_dir/." target/bench/anchor/
    cp -r "$best_dir/." target/bench/trusted/
    echo "trusted_available=true" >> "$GITHUB_OUTPUT"
    echo "trusted_run_id=$(jq -r '.run_id' "$best_dir/manifest.json")" >> "$GITHUB_OUTPUT"
    echo "trusted_commit=$(jq -r '.commit' "$best_dir/manifest.json")" >> "$GITHUB_OUTPUT"
    break
  fi
  [[ "$BENCH_BRANCH" == "$DEFAULT_BRANCH" ]] && break
done

if [[ ! -f target/bench/anchor/manifest.json && "$BENCH_BRANCH" != "$DEFAULT_BRANCH" ]]; then
  list_runs "$DEFAULT_BRANCH" success |
    jq -r '.workflow_runs[] | [.id, .head_sha] | @tsv' > "$trusted_candidates"
  while IFS=$'\t' read -r run_id commit; do
    [[ "$run_id" == "$GITHUB_RUN_ID" ]] && continue
    git merge-base --is-ancestor "$commit" "$GITHUB_SHA" || continue
    run_dir="$baseline_cache/main-${run_id}"
    bash .github/scripts/restore-benchmark-source.sh "$commit" "$run_dir"
    if [[ -f "$run_dir/boot.img" ]]; then
      mkdir -p target/bench/trusted
      cp -r "$run_dir/." target/bench/trusted/
      echo "trusted_available=true" >> "$GITHUB_OUTPUT"
      echo "trusted_run_id=$run_id" >> "$GITHUB_OUTPUT"
      echo "trusted_commit=$commit" >> "$GITHUB_OUTPUT"
      break
    fi
  done < "$trusted_candidates"
fi

echo "previous_available=false" >> "$GITHUB_OUTPUT"
previous_candidates="$baseline_cache/previous-candidates.txt"
list_runs "$BENCH_BRANCH" completed |
  jq -r '.workflow_runs[] | [.id, .head_sha] | @tsv' > "$previous_candidates"
while IFS=$'\t' read -r run_id commit; do
  [[ "$run_id" == "$GITHUB_RUN_ID" || "$commit" == "$GITHUB_SHA" ]] && continue
  git merge-base --is-ancestor "$commit" "$GITHUB_SHA" || continue
  run_dir="$baseline_cache/previous-${run_id}"
  bash .github/scripts/restore-benchmark-source.sh "$commit" "$run_dir"
  if [[ -f "$run_dir/boot.img" ]]; then
    mkdir -p target/bench/previous
    cp -r "$run_dir/." target/bench/previous/
    echo "previous_available=true" >> "$GITHUB_OUTPUT"
    echo "previous_run_id=$run_id" >> "$GITHUB_OUTPUT"
    echo "previous_commit=$commit" >> "$GITHUB_OUTPUT"
    break
  fi
done < "$previous_candidates"
