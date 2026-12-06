set -euo pipefail

run_json="$(gh api "repos/${GITHUB_REPOSITORY}/actions/runs/${ACCEPT_RUN_ID}")"
source_branch="$(jq -r '.head_branch' <<< "$run_json")"
source_commit="$(jq -r '.head_sha' <<< "$run_json")"
source_status="$(jq -r '.status' <<< "$run_json")"
source_workflow="$(jq -r '.path' <<< "$run_json")"

if [[ "$source_workflow" != ".github/workflows/kernel-benchmarks.yml" ]]; then
  echo "::error::Run $ACCEPT_RUN_ID is not a Kernel benchmarks workflow run."
  exit 1
fi
if [[ "$source_branch" != "$BENCH_BRANCH" ]]; then
  echo "::error::Run $ACCEPT_RUN_ID must be from the selected branch ($BENCH_BRANCH)."
  exit 1
fi
if [[ "$source_status" != "completed" ]]; then
  echo "::error::Benchmark run $ACCEPT_RUN_ID has not completed."
  exit 1
fi

mkdir -p selected-run target/bench/anchor
gh run download "$ACCEPT_RUN_ID" \
  --repo "$GITHUB_REPOSITORY" \
  --name kernel-benchmarks \
  --dir selected-run

result="$(find selected-run -path '*/head/results.json' -print -quit)"
[[ -n "$result" ]]
bash .github/scripts/restore-benchmark-source.sh "$source_commit" target/bench/anchor
python3 .github/scripts/benchmark-artifacts.py accept target/bench/anchor "$source_commit" \
  --report "$result" --branch "$source_branch" --run-id "$ACCEPT_RUN_ID"
