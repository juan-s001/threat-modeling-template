#!/usr/bin/env python3
"""Zero-dependency validator for threat-modeling-template.

Checks:
1. Relative markdown links & image references resolve to existing files.
2. SVG diagrams in examples/images/ are valid XML, GitHub-safe (no <foreignObject>),
   and referenced by at least one worked example.
3. Worked examples in examples/*.md contain required sections, unique STRIDE
   threat IDs, and explicit Implemented/Partial/Proposed status labels.
4. Every examples/*.md file is indexed in README.md and guides/method.md.
5. Traceability manifests in examples/traceability/*.json match their threat
   model's threat IDs 1:1, compute real verification coverage, and (when
   --doorkeeper-path is supplied) verify every referenced unittest method
   exists in the target repository.
"""
from __future__ import annotations

import argparse
import ast
import collections
import json
import pathlib
import re
import sys
from xml.parsers import expat

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent

LINK_RE = re.compile(r"!?\[[^\]]*\]\(([^)]+)\)")
STRIDE_ROW_RE = re.compile(r"^\|\s*([STRIDE]-\d+)\s*\|(.+)$", re.MULTILINE)
MERMAID_BLOCK_RE = re.compile(r"```mermaid\n(.*?)```", re.DOTALL)
MERMAID_EDGE_LABEL_RE = re.compile(r"-->\|([^|]+)\||-\.->\|([^|]+)\||<-->\|([^|]+)\|")
VALID_COVERAGE = {"verified", "partial", "gap"}
VALID_MITIGATION = {"implemented", "partial", "proposed"}


def strip_code_blocks(text: str) -> str:
    return re.sub(r"```.*?```", "", text, flags=re.DOTALL)


def check_links(errors: list[str]) -> set[pathlib.Path]:
    referenced_svgs: set[pathlib.Path] = set()
    md_files = (
        [REPO_ROOT / "README.md"]
        + sorted((REPO_ROOT / "guides").glob("*.md"))
        + sorted((REPO_ROOT / "templates").glob("*.md"))
        + sorted((REPO_ROOT / "examples").glob("*.md"))
    )
    for md in md_files:
        cleaned = strip_code_blocks(md.read_text(encoding="utf-8"))
        for raw_target in LINK_RE.findall(cleaned):
            target = raw_target.strip().split()[0]
            if target.startswith(("http://", "https://", "mailto:", "#")):
                continue
            path_part = target.split("#", 1)[0]
            if not path_part:
                continue
            resolved = (md.parent / path_part).resolve()
            if not resolved.exists():
                errors.append(f"Broken link in {md.relative_to(REPO_ROOT)}: {raw_target}")
            elif resolved.suffix.lower() == ".svg":
                referenced_svgs.add(resolved)
    return referenced_svgs


def validate_svg_xml(svg_path: pathlib.Path) -> list[str]:
    """Parse SVG with expat while forbidding DTD/ENTITY declarations (XXE/billion-laughs safe)."""
    issues: list[str] = []
    raw = svg_path.read_bytes()

    def forbid_dtd(*_args: object) -> None:
        raise ValueError("DTD / DOCTYPE declarations are forbidden in SVGs")

    def forbid_entity(*_args: object) -> None:
        raise ValueError("XML ENTITY declarations are forbidden in SVGs")

    def on_start(name: str, _attrs: dict[str, str]) -> None:
        if name.split(":")[-1] == "foreignObject":
            issues.append(
                f"Disallowed <foreignObject> in {svg_path.relative_to(REPO_ROOT)} "
                "(stripped by GitHub SVG sanitizer)"
            )

    parser = expat.ParserCreate()
    parser.StartDoctypeDeclHandler = forbid_dtd
    parser.EntityDeclHandler = forbid_entity
    parser.UnparsedEntityDeclHandler = forbid_entity
    parser.StartElementHandler = on_start
    try:
        parser.Parse(raw, True)
    except (expat.ExpatError, ValueError) as exc:
        issues.append(f"Invalid SVG XML in {svg_path.relative_to(REPO_ROOT)}: {exc}")
    return issues


def check_svgs(referenced_svgs: set[pathlib.Path], errors: list[str]) -> int:
    svg_dir = REPO_ROOT / "examples" / "images"
    svgs = sorted(svg_dir.glob("*.svg")) if svg_dir.exists() else []
    for svg in svgs:
        errors.extend(validate_svg_xml(svg))
        if svg.resolve() not in referenced_svgs:
            errors.append(f"Unreferenced SVG diagram: {svg.relative_to(REPO_ROOT)}")
    return len(svgs)


def extract_stride_ids(md_path: pathlib.Path) -> list[tuple[str, str]]:
    text = strip_code_blocks(md_path.read_text(encoding="utf-8"))
    return [(m.group(1), m.group(2)) for m in STRIDE_ROW_RE.finditer(text)]


def check_examples(errors: list[str]) -> dict[pathlib.Path, set[str]]:
    readme_text = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    method_text = (REPO_ROOT / "guides" / "method.md").read_text(encoding="utf-8")
    example_threats: dict[pathlib.Path, set[str]] = {}

    for md in sorted((REPO_ROOT / "examples").glob("*.md")):
        rel = md.relative_to(REPO_ROOT)
        text = md.read_text(encoding="utf-8")
        lower = text.lower()

        if str(rel) not in readme_text:
            errors.append(f"Example not indexed in README.md: {rel}")
        if str(rel) not in method_text:
            errors.append(f"Example not indexed in guides/method.md: {rel}")

        if "images/" not in text:
            errors.append(f"Example missing embedded SVG diagram: {rel}")
        if "attack tree" not in lower:
            errors.append(f"Example missing Crown-Jewel Attack Tree section: {rel}")
        if "kill switch" not in lower and "kill-switch" not in lower:
            errors.append(f"Example missing Detection & Kill-Switch section: {rel}")
        if "launch blocker" not in lower and "prod blocker" not in lower:
            errors.append(f"Example missing Launch/Prod readiness gate: {rel}")
        if "what i got wrong" not in lower:
            errors.append(f"Example missing second-pass 'What I got wrong' section: {rel}")

        rows = extract_stride_ids(md)
        if not rows:
            errors.append(f"No STRIDE rows found in {rel}")
            continue

        seen: set[str] = set()
        for tid, row_body in rows:
            if tid in seen:
                errors.append(f"Duplicate STRIDE threat ID {tid} in {rel}")
            seen.add(tid)
            if not re.search(r"\b(Implemented|Partial|Proposed)\b", row_body):
                errors.append(
                    f"STRIDE row {tid} in {rel} missing Implemented/Partial/Proposed status"
                )
        example_threats[md.resolve()] = seen

    return example_threats


def index_python_tests(repo_path: pathlib.Path) -> dict[str, set[str]]:
    """Map relative test file path -> set of 'fn' and 'Class.method' names."""
    index: dict[str, set[str]] = {}
    tests_dir = repo_path / "tests"
    if not tests_dir.exists():
        return index
    for py in sorted(tests_dir.glob("test_*.py")):
        rel = str(py.relative_to(repo_path))
        tree = ast.parse(py.read_text(encoding="utf-8"))
        names: set[str] = set()
        for node in tree.body:
            if isinstance(node, ast.FunctionDef) and node.name.startswith("test_"):
                names.add(node.name)
            elif isinstance(node, ast.ClassDef):
                for sub in node.body:
                    if isinstance(sub, ast.FunctionDef) and sub.name.startswith("test_"):
                        names.add(f"{node.name}.{sub.name}")
        index[rel] = names
    return index


def check_traceability(
    example_threats: dict[pathlib.Path, set[str]],
    doorkeeper_path: pathlib.Path | None,
    errors: list[str],
) -> list[str]:
    summaries: list[str] = []
    trace_dir = REPO_ROOT / "examples" / "traceability"
    if not trace_dir.exists():
        return summaries

    dk_tests = index_python_tests(doorkeeper_path) if doorkeeper_path else None

    for manifest_path in sorted(trace_dir.glob("*.json")):
        rel = manifest_path.relative_to(REPO_ROOT)
        try:
            data = json.loads(manifest_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            errors.append(f"Invalid JSON in {rel}: {exc}")
            continue

        for key in ("system", "threat_model", "id_prefix", "threats"):
            if key not in data:
                errors.append(f"Missing required key '{key}' in {rel}")
                continue

        tm_path = (REPO_ROOT / data["threat_model"]).resolve()
        if tm_path not in example_threats:
            errors.append(f"Traceability manifest {rel} points to unknown model: {data['threat_model']}")
            continue

        prefix = data["id_prefix"]
        model_ids = example_threats[tm_path]
        manifest_ids: set[str] = set()
        global_ids: set[str] = set()
        counts: collections.Counter[str] = collections.Counter()
        checked_tests = 0

        for entry in data["threats"]:
            gid = entry.get("global_id", "")
            tid = entry.get("threat_id", "")
            cov = entry.get("coverage", "")
            mit = entry.get("mitigation_status", "")

            if not gid.startswith(f"{prefix}-"):
                errors.append(f"{rel}: global_id '{gid}' does not start with '{prefix}-'")
            if gid in global_ids:
                errors.append(f"{rel}: duplicate global_id '{gid}'")
            global_ids.add(gid)

            if tid in manifest_ids:
                errors.append(f"{rel}: duplicate threat_id '{tid}'")
            manifest_ids.add(tid)

            if cov not in VALID_COVERAGE:
                errors.append(f"{rel} ({gid}): invalid coverage '{cov}'")
            if mit not in VALID_MITIGATION:
                errors.append(f"{rel} ({gid}): invalid mitigation_status '{mit}'")
            if cov == "verified" and not entry.get("test_refs"):
                errors.append(f"{rel} ({gid}): marked verified but has empty test_refs")
            if "direct_threat_test" not in entry or not isinstance(entry["direct_threat_test"], bool):
                errors.append(f"{rel} ({gid}): missing boolean 'direct_threat_test'")
            elif cov == "verified" and not entry["direct_threat_test"]:
                errors.append(f"{rel} ({gid}): marked verified but direct_threat_test is false")

            counts[cov] += 1

            if dk_tests is not None and data["system"].lower() == "doorkeeper":
                for ref in entry.get("test_refs", []):
                    if "::" not in ref:
                        errors.append(f"{rel} ({gid}): invalid test_ref format '{ref}'")
                        continue
                    file_part, sym_part = ref.split("::", 1)
                    if file_part not in dk_tests:
                        errors.append(f"{rel} ({gid}): test file not found in Doorkeeper: {file_part}")
                    elif sym_part not in dk_tests[file_part]:
                        errors.append(
                            f"{rel} ({gid}): test symbol '{sym_part}' not found in {file_part}"
                        )
                    else:
                        checked_tests += 1

        missing = sorted(model_ids - manifest_ids)
        extra = sorted(manifest_ids - model_ids)
        if missing:
            errors.append(f"{rel}: missing threat IDs from model: {', '.join(missing)}")
        if extra:
            errors.append(f"{rel}: extra threat IDs not in model: {', '.join(extra)}")

        total = len(data["threats"])
        v = counts["verified"]
        p = counts["partial"]
        g = counts["gap"]
        extra_note = f", {checked_tests} test refs verified in target repo" if dk_tests is not None else ""
        summaries.append(
            f"{data['system']} ({total} threats): "
            f"{v} verified ({v/total*100:.1f}%), "
            f"{p} partial ({p/total*100:.1f}%), "
            f"{g} gap ({g/total*100:.1f}%){extra_note}"
        )

    return summaries


def check_mermaid_blocks(errors: list[str]) -> int:
    """Catch Mermaid syntax pitfalls (such as unquoted parentheses inside |...| edge labels)."""
    block_count = 0
    md_files = (
        sorted((REPO_ROOT / "guides").glob("*.md"))
        + sorted((REPO_ROOT / "templates").glob("*.md"))
        + sorted((REPO_ROOT / "examples").glob("*.md"))
    )
    for md in md_files:
        text = md.read_text(encoding="utf-8")
        for idx, block in enumerate(MERMAID_BLOCK_RE.findall(text), 1):
            block_count += 1
            for m in MERMAID_EDGE_LABEL_RE.finditer(block):
                label = next(g for g in m.groups() if g is not None).strip()
                if ("(" in label or ")" in label) and not (
                    label.startswith('"') and label.endswith('"')
                ):
                    errors.append(
                        f"Unquoted parentheses in Mermaid edge label in "
                        f"{md.relative_to(REPO_ROOT)} (block #{idx}): |{label}|"
                    )
    return block_count


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate threat models, SVGs, links, and traceability.")
    parser.add_argument(
        "--doorkeeper-path",
        type=pathlib.Path,
        default=None,
        help="Optional path to local Doorkeeper repo to verify referenced unittest methods exist.",
    )
    args = parser.parse_args()

    errors: list[str] = []
    referenced_svgs = check_links(errors)
    svg_count = check_svgs(referenced_svgs, errors)
    mermaid_count = check_mermaid_blocks(errors)
    example_threats = check_examples(errors)
    dk_path = args.doorkeeper_path.resolve() if args.doorkeeper_path else None
    summaries = check_traceability(example_threats, dk_path, errors)

    if errors:
        print(f"VALIDATION FAILED ({len(errors)} error(s)):", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print(
        f"VALIDATION PASSED: {len(example_threats)} worked examples, "
        f"{sum(len(v) for v in example_threats.values())} STRIDE threats, "
        f"{svg_count} SVG diagrams, {mermaid_count} Mermaid blocks, 0 broken links."
    )
    for line in summaries:
        print(f"  Traceability -> {line}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
