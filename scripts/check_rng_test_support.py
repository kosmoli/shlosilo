#!/usr/bin/env python3
"""Keep fixed/scripted RNG helpers out of production dependency graphs."""

import json
import subprocess
import sys
import tomllib
from pathlib import Path


REPO = Path(__file__).resolve().parent.parent
PACKAGE = "rng-test-support"
SUPPORT_DIR = "tests/support/rng-test-support"
DEPENDENCY_KINDS = {"dependencies", "build-dependencies", "dev-dependencies"}
METADATA_COMMAND = [
    "cargo",
    "metadata",
    "--offline",
    "--locked",
    "--no-deps",
    "--format-version",
    "1",
]
TREE_COMMAND = [
    "cargo",
    "tree",
    "--offline",
    "--locked",
    "-e",
    "normal,build",
    "--workspace",
]


def load_manifest(path):
    try:
        with path.open("rb") as handle:
            return tomllib.load(handle)
    except OSError as exc:
        return f"cannot read {path}: {exc}"
    except tomllib.TOMLDecodeError as exc:
        return f"cannot parse {path}: {exc}"


def dependency_tables(value, path=()):
    """Yield every dependency table, including target-specific tables."""
    if not isinstance(value, dict):
        return
    for key, child in value.items():
        child_path = path + (key,)
        if key in DEPENDENCY_KINDS and isinstance(child, dict):
            yield child_path, child
        yield from dependency_tables(child, child_path)


def dependency_references(value, path=()):
    """Yield every dependency table that names the support package."""
    for table_path, table in dependency_tables(value, path):
        for dependency, specification in table.items():
            if dependency == PACKAGE or (
                isinstance(specification, dict)
                and specification.get("package") == PACKAGE
            ):
                yield table_path


def support_dependency_tables(document):
    """Return every non-empty dependency table in the support manifest."""
    return [path for path, table in dependency_tables(document) if table]


def table_name(path):
    return ".".join(path)


def tree_package_nodes(output):
    """Yield exact support-package nodes from cargo tree output."""
    for line in output.splitlines():
        tokens = (
            line.replace("├──", " ")
            .replace("└──", " ")
            .replace("│", " ")
            .split()
        )
        if any(
            token == PACKAGE and tokens[index + 1].startswith("v")
            for index, token in enumerate(tokens[:-1])
        ):
            yield line.strip()


def relative_name(path):
    return path.relative_to(REPO).as_posix()


def is_support_path(path):
    try:
        relative = path.relative_to(REPO)
    except ValueError:
        return False
    support = Path(SUPPORT_DIR)
    return relative == support or support in relative.parents


def walk_files(root, excluded_names=(), exclude_target=False, exclude_support=False):
    """Walk files while pruning excluded directory names."""
    if not root.exists():
        return
    for entry in sorted(root.iterdir()):
        if exclude_support and is_support_path(entry):
            continue
        if entry.is_dir():
            if entry.is_symlink():
                continue
            if entry.name in excluded_names:
                continue
            if exclude_target and entry.name.startswith("target"):
                continue
            yield from walk_files(
                entry,
                excluded_names=excluded_names,
                exclude_target=exclude_target,
                exclude_support=exclude_support,
            )
        else:
            yield entry


def run_command(command, label):
    print("RUN: " + " ".join(command))
    try:
        result = subprocess.run(
            command,
            cwd=REPO,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            check=False,
        )
    except OSError as exc:
        print(f"FAIL: cannot run {label}: {exc}", file=sys.stderr)
        return None
    if result.returncode != 0:
        sys.stdout.write(result.stdout)
        print(f"FAIL: {label} exited {result.returncode}", file=sys.stderr)
        return None
    return result.stdout


def production_literal_files(errors):
    files = set()

    builds = REPO / "builds"
    if not builds.is_dir():
        errors.append("builds/: missing production build directory")
    else:
        files.update(path for path in walk_files(builds) if path.is_file())

    for path in walk_files(
        REPO,
        excluded_names={".git"},
        exclude_target=True,
        exclude_support=True,
    ):
        if path.name == "build.rs":
            files.add(path)

    forgebox = REPO / "flux/forgebox"
    if not forgebox.is_dir():
        errors.append("flux/forgebox/: missing firmware directory")
    else:
        files.update(
            path
            for path in walk_files(
                forgebox,
                excluded_names={".git", "build"},
                exclude_target=True,
                exclude_support=True,
            )
            if path.is_file()
        )

    cargo_config = REPO / ".cargo"
    if cargo_config.is_dir():
        for path in walk_files(
            cargo_config,
            excluded_names={".git"},
            exclude_target=True,
            exclude_support=True,
        ):
            if path.suffix == ".toml":
                files.add(path)

    for relative in ("probes/noalloc/Cargo.toml", "fuzz/Cargo.toml"):
        path = REPO / relative
        if not path.is_file():
            errors.append(f"{relative}: missing production manifest")
        else:
            files.add(path)

    return files


def main():
    errors = []
    root_path = REPO / "Cargo.toml"
    root = load_manifest(root_path)
    if isinstance(root, str):
        errors.append(root)
        root = {}

    root_dev_dependencies = root.get("dev-dependencies", {})
    if PACKAGE not in root_dev_dependencies:
        errors.append(f"Cargo.toml: missing {PACKAGE} in root [dev-dependencies]")

    support_path = REPO / SUPPORT_DIR / "Cargo.toml"
    support = load_manifest(support_path)
    if isinstance(support, str):
        errors.append(support)
    else:
        if support.get("package", {}).get("name") != PACKAGE:
            errors.append(
                f"{relative_name(support_path)}: [package].name must be {PACKAGE}"
            )
        for table in support_dependency_tables(support):
            errors.append(
                f"{relative_name(support_path)}: [{table_name(table)}] must be "
                "empty; the support crate must be dependency-free"
            )

    manifests = [
        path
        for path in walk_files(
            REPO,
            excluded_names={".git", "build", "node_modules"},
            exclude_target=True,
            exclude_support=True,
        )
        if path.name == "Cargo.toml"
    ]
    if root_path not in manifests:
        errors.append("Cargo.toml: root manifest was not enumerated")
    for manifest in manifests:
        document = root if manifest == root_path else load_manifest(manifest)
        if isinstance(document, str):
            errors.append(document)
            continue
        for table in dependency_references(document):
            allowed = manifest == root_path and table == ("dev-dependencies",)
            if not allowed:
                errors.append(
                    f"{relative_name(manifest)}: [{table_name(table)}] references "
                    f"{PACKAGE}; only root [dev-dependencies] may reference it"
                )

    workspace = root.get("workspace", {})
    excludes = workspace.get("exclude", [])
    if not isinstance(excludes, list):
        errors.append("Cargo.toml: [workspace].exclude must be an array")
    else:
        normalized_excludes = [
            item.replace("\\", "/").removeprefix("./").rstrip("/")
            for item in excludes
        ]
        if SUPPORT_DIR not in normalized_excludes:
            errors.append(
                f"Cargo.toml: [workspace].exclude must contain {SUPPORT_DIR}"
            )

    for path in sorted(production_literal_files(errors)):
        try:
            contents = path.read_bytes()
        except OSError as exc:
            errors.append(f"{relative_name(path)}: cannot read production file: {exc}")
            continue
        if PACKAGE.encode("ascii") in contents:
            errors.append(
                f"{relative_name(path)}: production file contains literal {PACKAGE}"
            )

    if errors:
        for error in errors:
            print(f"FAIL: {error}", file=sys.stderr)
        return 1

    metadata_output = run_command(METADATA_COMMAND, "cargo metadata")
    if metadata_output is None:
        return 1
    try:
        metadata = json.loads(metadata_output)
    except json.JSONDecodeError as exc:
        print(f"FAIL: cargo metadata returned invalid JSON: {exc}", file=sys.stderr)
        return 1

    packages = metadata.get("packages", [])
    members = metadata.get("workspace_members", [])
    if not isinstance(packages, list) or not isinstance(members, list):
        print("FAIL: cargo metadata omitted packages/workspace_members", file=sys.stderr)
        return 1
    packages_by_id = {package.get("id"): package for package in packages}
    support_manifest = support_path.resolve()
    for member in members:
        package = packages_by_id.get(member)
        if package is None:
            errors.append(f"cargo metadata: workspace member {member} has no package")
        elif Path(package.get("manifest_path", "")).resolve() == support_manifest:
            errors.append(
                "cargo metadata: workspace_members contains "
                f"{relative_name(support_path)}"
            )
    if errors:
        for error in errors:
            print(f"FAIL: {error}", file=sys.stderr)
        return 1

    tree_output = run_command(TREE_COMMAND, "cargo tree")
    if tree_output is None:
        return 1
    for node in tree_package_nodes(tree_output):
        errors.append(f"cargo tree normal/build graph contains {PACKAGE} node: {node}")
    if errors:
        for error in errors:
            print(f"FAIL: {error}", file=sys.stderr)
        return 1

    print(
        "PASS: rng-test-support is dependency-free, root-dev-only, "
        "workspace-excluded, and absent from production/build graphs"
    )
    return 0


def self_test():
    direct = {"dependencies": {PACKAGE: "0.1"}}
    alias = {"dependencies": {"fixture": {"package": PACKAGE, "path": "fixture"}}}
    target = {
        "target": {
            "cfg(unix)": {"dev-dependencies": {PACKAGE: {"path": "fixture"}}}
        }
    }
    assert list(dependency_references(direct)) == [("dependencies",)]
    assert list(dependency_references(alias)) == [("dependencies",)]
    assert list(dependency_references(target)) == [
        ("target", "cfg(unix)", "dev-dependencies")
    ]

    support_dependencies = {
        "dependencies": {"shlosilo": {"path": "../.."}},
        "build-dependencies": {"cc": "1"},
        "dev-dependencies": {"helper": "1"},
        "target": {"cfg(unix)": {"dependencies": {"libc": "0.2"}}},
    }
    assert support_dependency_tables(support_dependencies) == [
        ("dependencies",),
        ("build-dependencies",),
        ("dev-dependencies",),
        ("target", "cfg(unix)", "dependencies"),
    ]
    assert support_dependency_tables({"dependencies": {}}) == []

    assert list(tree_package_nodes("├── rng-test-support v0.1.0 (/fixture)\n"))
    assert list(tree_package_nodes("└── rng-test-support v0.1.0 (*)\n"))
    assert not list(tree_package_nodes("├── rng-test-support-extra v0.1.0\n"))
    assert not list(tree_package_nodes("├── other-rng-test-support v0.1.0\n"))

    print("PASS: rng-test-support gate helper self-test")
    return 0


if __name__ == "__main__":
    if sys.argv[1:] == ["--self-test"]:
        sys.exit(self_test())
    if sys.argv[1:]:
        print(f"usage: {Path(__file__).name} [--self-test]", file=sys.stderr)
        sys.exit(2)
    sys.exit(main())
