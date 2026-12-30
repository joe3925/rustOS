set -euo pipefail

commit="$1"
destination="$2"
[[ "$commit" =~ ^[0-9a-f]{40}$ ]]
download="$(mktemp -d "$RUNNER_TEMP/leeward-benchmark-source.XXXXXX")"
trap 'rm -rf -- "$download"' EXIT
artifact_name="kernel-benchmark-source-v${BENCH_ENV_VERSION}-${commit}"
gh api --paginate \
  "repos/${GITHUB_REPOSITORY}/actions/artifacts?name=${artifact_name}&per_page=100" \
  > "$download/artifacts.json"
jq -sr --arg commit "$commit" --arg name "$artifact_name" '
  [.[].artifacts[] | select(.name == $name and .expired == false and .workflow_run.head_sha == $commit)]
  | sort_by(.created_at, .id) | reverse | .[].id
' "$download/artifacts.json" > "$download/candidates.txt"
while read -r artifact_id; do
  source_dir="$download/candidate-$artifact_id"
  gh api "repos/${GITHUB_REPOSITORY}/actions/artifacts/${artifact_id}/zip" > "$source_dir.zip"
  unzip -q "$source_dir.zip" -d "$source_dir"
  if ! python3 .github/scripts/benchmark-artifacts.py validate "$source_dir" "$commit"; then
    continue
  fi
  mkdir -p "$destination"
  cp -r "$source_dir/." "$destination/"
  echo "Restored PGO image for $commit from artifact $artifact_id."
  exit 0
done < "$download/candidates.txt"
echo "No saved PGO image is available for $commit."
