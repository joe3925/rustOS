import argparse
import hashlib
import json
import os
import re
import shutil
from pathlib import Path, PurePosixPath


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


def artifact_file(directory, name):
    relative = PurePosixPath(name)
    if relative.is_absolute() or any(part in (".", "..") for part in relative.parts):
        raise ValueError(f"Invalid artifact path: {name}")
    path = directory.joinpath(*relative.parts)
    if not path.is_file() or not path.resolve().is_relative_to(directory.resolve()):
        raise ValueError(f"Missing or invalid artifact file: {path}")
    return path


def validate_source(directory, commit, environment):
    source = read_json(directory / "source.json")
    profiles = read_json(directory / "profiles/profiles.json")
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError("Source commit must be a full commit ID")
    expected = {"schema": 1, "commit": commit, "environment_version": environment,
                "platform": "x86_64-uefi", "profile": "release"}
    if any(source.get(key) != value for key, value in expected.items()):
        raise ValueError("Source identity or benchmark environment differs")
    if (directory / "environment-version").read_text().strip() != environment:
        raise ValueError("Benchmark environment marker differs")
    if (profiles.get("schema") != 1 or profiles.get("source_commit") != commit
            or profiles.get("merged") is not True or not profiles.get("profiles", {}).get("kernel")
            or any(profiles.get(key) != source.get(key) for key in ("compiler", "platform", "profile"))):
        raise ValueError("PGO profile identity differs from the source")
    required = {"boot.img", "profiles/profiles.json"}
    required.update("profiles/" + name for name in profiles["profiles"].values())
    verified = set()
    for line in (directory / "checksums.sha256").read_text().splitlines():
        digest, name = line.split("  ", 1)
        if not re.fullmatch(r"[0-9a-f]{64}", digest) or name in verified:
            raise ValueError("Invalid or duplicate artifact checksum")
        with artifact_file(directory, name).open("rb") as source_file:
            actual = hashlib.file_digest(source_file, "sha256").hexdigest()
        if actual != digest:
            raise ValueError(f"Artifact checksum differs: {name}")
        verified.add(name)
    if not required.issubset(verified):
        raise ValueError("Artifact checksums do not cover all source files")
    return source


def validate_report(directory):
    report = read_json(directory / "results.json")
    if (report.get("schema") != "leeward.bench-run.v1" or report.get("protocol_version") != 1
            or not report.get("runs") or any(run.get("complete") is not True
            or run.get("status") != "passed" for run in report["runs"])):
        raise ValueError("Benchmark report is incomplete or failed")
    for run in report["runs"]:
        events = run.get("events")
        if not events or events[0]["kind"] != "run_start" or sum(e["kind"] == "run_start" for e in events) != 1:
            raise ValueError("Benchmark report requires one run_start")
        start = events[0]["payload"]
        if ("benchpack" in run or "benchpack_version" in start or start.get("instrumented")
                or any(event["kind"] == "trace_ready" for event in events)):
            raise ValueError("Captured runs cannot be promoted to a benchmark baseline")
    return report


parser = argparse.ArgumentParser()
parser.add_argument("action", choices=("create", "validate", "validate-anchor", "accept"))
parser.add_argument("directory", type=Path)
parser.add_argument("commit")
parser.add_argument("--environment", default=os.environ.get("BENCH_ENV_VERSION"), required=False)
parser.add_argument("--profiles", type=Path)
parser.add_argument("--image", type=Path)
parser.add_argument("--report", type=Path)
parser.add_argument("--branch")
parser.add_argument("--run-id")
arguments = parser.parse_args()
directory = arguments.directory
if not arguments.environment:
    parser.error("--environment or BENCH_ENV_VERSION is required")

try:
    if arguments.action == "create":
        if arguments.profiles is None or arguments.image is None:
            parser.error("create requires --profiles and --image")
        (directory / "profiles").mkdir(parents=True, exist_ok=True)
        profiles = read_json(arguments.profiles / "profiles.json")
        profiles["source_commit"] = arguments.commit
        for name in profiles["profiles"].values():
            source = artifact_file(arguments.profiles, name)
            destination = directory / "profiles" / name
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, destination)
        shutil.copy2(arguments.image, directory / "boot.img")
        (directory / "environment-version").write_text(arguments.environment + "\n")
        write_json(directory / "profiles/profiles.json", profiles)
        write_json(directory / "source.json", {
            "schema": 1, "commit": arguments.commit, "environment_version": arguments.environment,
            "run_id": os.environ["GITHUB_RUN_ID"], "run_attempt": os.environ["GITHUB_RUN_ATTEMPT"],
            **{key: profiles[key] for key in ("compiler", "platform", "profile")},
        })
        names = ["boot.img", "environment-version", "source.json", "profiles/profiles.json"]
        names.extend("profiles/" + name for name in profiles["profiles"].values())
        lines = []
        for name in sorted(set(names)):
            with artifact_file(directory, name).open("rb") as source_file:
                digest = hashlib.file_digest(source_file, "sha256").hexdigest()
            lines.append(f"{digest}  {name}\n")
        (directory / "checksums.sha256").write_text("".join(lines))
    validate_source(directory, arguments.commit, arguments.environment)
    if arguments.action == "validate-anchor":
        validate_report(directory)
        anchor = read_json(directory / "manifest.json")
        if (anchor.get("schema") != 1 or anchor.get("commit") != arguments.commit
                or anchor.get("environment_version") != arguments.environment
                or anchor.get("branch") != arguments.branch
                or not str(anchor.get("accepted_by_run", "")).isdigit()):
            raise ValueError("Trusted baseline identity differs")
    elif arguments.action == "accept":
        if arguments.report is None or not arguments.branch or not arguments.run_id:
            parser.error("accept requires --report, --branch, and --run-id")
        validate_report(arguments.report.parent)
        reported_source = read_json(arguments.report.parent / "source.json")
        source = read_json(directory / "source.json")
        if any(reported_source.get(key) != source.get(key)
               for key in ("commit", "compiler", "platform", "profile", "environment_version")):
            raise ValueError("Benchmark report source differs from the restored source")
        with (arguments.report.parent / "boot.img").open("rb") as image:
            report_digest = hashlib.file_digest(image, "sha256").hexdigest()
        with (directory / "boot.img").open("rb") as image:
            source_digest = hashlib.file_digest(image, "sha256").hexdigest()
        if report_digest != source_digest:
            raise ValueError("Benchmark report image differs from the restored source")
        shutil.copy2(arguments.report, directory / "results.json")
        write_json(directory / "manifest.json", {
            "schema": 1, "commit": arguments.commit, "branch": arguments.branch,
            "environment_version": arguments.environment, "run_id": arguments.run_id,
            "accepted_by_run": os.environ["GITHUB_RUN_ID"],
        })
except (OSError, ValueError, KeyError, TypeError) as error:
    raise SystemExit(f"Invalid benchmark artifact: {error}")
