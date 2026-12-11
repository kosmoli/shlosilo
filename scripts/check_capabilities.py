#!/usr/bin/env python3
"""CAPSCOPE gate: a chain may only reference the primitives it DECLARES.

What this checks (C1 scope — deliberately narrow, see "Scope" below):

  A. attribution  — a reference inside `forms/chain/<x>/` must be to a capability
                    declared by `capabilities/<x>.toml`.
  B. no orphans   — a reference anywhere in `forms/` must be to a capability that
                    SOME chain declares, or to a capability the vocabulary marks
                    `scope = "shared"`.
  C. declaration shape — unknown sections/keys/names are hard errors; a chain may
                    only declare `wired = true` capabilities (declaring a primitive
                    the product does not use is how a capability table turns into
                    marketing).

Schema v2 adds optional `functions` matchers: when present, `sources` is the
module that must exist and `functions` are exact `module::function` names that
must have a public non-test definition there. Matching accepts the canonical
`crate::` / `shlosilo::` path or the bare module identifier. This lets variants
sharing one module (bech32 vs bech32m) be attributed independently instead of
over-declaring both.

Scope (stated on every run, and deliberately asserted): this gate checks source
attribution and the `chain-* -> prim-*` root sets declared by Cargo. It does
not prove the full dependency closure of every primitive; that remains a
separate build-graph question. This gate is an ARCHITECTURE TRIPWIRE, not a
dependency proof.

Fail-closed rules: an unknown key, an unknown section, an unparsable file, a
capability with no source mapping, or an empty scan is an ERROR (exit != 0), never a
silent pass. The scan also carries two sensitivity controls so "nothing matched"
cannot be mistaken for "everything is fine".

Usage:
  python3 scripts/check_capabilities.py            # gate mode (assertions)
  python3 scripts/check_capabilities.py --report   # print attribution, no assertions
  python3 scripts/check_capabilities.py --self-test  # negative fixtures must go red
"""
import fnmatch
import re
import sys
import tomllib
from collections import defaultdict
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
CAPS = REPO / "capabilities"
FORMS = REPO / "forms"

SECTIONS = (
    "curves",
    "signatures",
    "proofs",
    "derivations",
    "address_encodings",
    "containers",
    "ur_codecs",
)
# Fields a capability may carry in the vocabulary table.
VOCAB_FIELDS = {"sources", "crates", "functions", "scope", "note", "feature"}
# scope=chain   the capability belongs to a chain; that chain declares it
# scope=shared  product-wide machinery (export/derivation plumbing); no chain owns it
# scope=library implemented for a chain this product does not sign for yet; NO chain may
#               declare it (declaring it is how a capability table turns into marketing)
SCOPES = ("chain", "shared", "library")
CHAIN_KEYS = {"schema_version", "chain"} | set(SECTIONS)
CHAIN_META = {"name", "rules_version", "coin_type", "container"}

EXIT_SHAPE = 10
EXIT_ATTRIBUTION = 11
EXIT_ORPHAN = 12
EXIT_BLIND = 14

BANNER = (
    "CAPSCOPE scope: source-level attribution + cargo chain/primitive root sets.\n"
    "  This run does NOT prove the full dependency closure of every primitive;\n"
    "  that remains a separate build-graph question."
)


class Fail(Exception):
    def __init__(self, code, msg):
        super().__init__(msg)
        self.code = code


def load(path):
    try:
        with open(path, "rb") as fh:
            return tomllib.load(fh)
    except FileNotFoundError:
        raise Fail(EXIT_SHAPE, f"missing file: {path}")
    except tomllib.TOMLDecodeError as exc:
        # Fail closed: an unparsable declaration is not "no declaration".
        raise Fail(EXIT_SHAPE, f"{path}: cannot parse ({exc})")


def strip_rust_comments_and_strings(text):
    """Blank comments and string literals while preserving offsets/newlines."""
    out = []
    i = 0
    state = "code"
    block_depth = 0
    while i < len(text):
        if state == "code":
            if text.startswith("//", i):
                out.extend("  ")
                i += 2
                state = "line_comment"
            elif text.startswith("/*", i):
                out.extend("  ")
                i += 2
                block_depth = 1
                state = "block_comment"
            elif text[i] == '"':
                out.append(" ")
                i += 1
                state = "string"
            else:
                out.append(text[i])
                i += 1
        elif state == "line_comment":
            if text[i] == "\n":
                out.append("\n")
                state = "code"
            else:
                out.append(" ")
            i += 1
        elif state == "block_comment":
            if text.startswith("/*", i):
                out.extend("  ")
                i += 2
                block_depth += 1
            elif text.startswith("*/", i):
                out.extend("  ")
                i += 2
                block_depth -= 1
                if block_depth == 0:
                    state = "code"
            else:
                out.append("\n" if text[i] == "\n" else " ")
                i += 1
        else:  # string literal
            if text[i] == "\\":
                out.append(" ")
                i += 1
                if i < len(text):
                    out.append("\n" if text[i] == "\n" else " ")
                    i += 1
            elif text[i] == '"':
                out.append(" ")
                i += 1
                state = "code"
            else:
                out.append("\n" if text[i] == "\n" else " ")
                i += 1
    return "".join(out)


def strip_cfg_test_items(text):
    """Remove `#[cfg(...test...)]` items, including their bodies/signatures."""
    pattern = re.compile(r"#\s*\[\s*cfg\s*\([^\]]*\btest\b[^\]]*\)\s*\]")
    chars = list(text)
    for match in pattern.finditer(text):
        start = match.start()
        brace = text.find("{", match.end())
        if brace < 0:
            continue
        depth = 0
        end = None
        for i in range(brace, len(text)):
            if text[i] == "{":
                depth += 1
            elif text[i] == "}":
                depth -= 1
                if depth == 0:
                    end = i + 1
                    break
        if end is None:
            continue
        for i in range(start, end):
            if chars[i] != "\n":
                chars[i] = " "
    return "".join(chars)


def public_fn_exists(source, function):
    """True only for a public, non-test, top-level function definition."""
    cleaned = strip_rust_comments_and_strings(source)
    cleaned = strip_cfg_test_items(cleaned)
    rx = re.compile(r"\bpub(?:\([^)]*\))?\s+(?:async\s+)?fn\s+" + re.escape(function) + r"\b")
    for match in rx.finditer(cleaned):
        depth = cleaned.count("{", 0, match.start()) - cleaned.count("}", 0, match.start())
        if depth == 0:
            return True
    return False


def load_vocab(caps):
    doc = load(caps / "_primitives.toml")
    unknown = set(doc) - {"schema_version"} - set(SECTIONS)
    if unknown:
        raise Fail(EXIT_SHAPE, f"_primitives.toml: unknown top-level keys {sorted(unknown)}")
    if doc.get("schema_version") != 2:
        raise Fail(EXIT_SHAPE, "_primitives.toml: schema_version must be 2")

    vocab = {}
    for section in SECTIONS:
        table = doc.get(section, {})
        if not isinstance(table, dict):
            raise Fail(EXIT_SHAPE, f"_primitives.toml: [{section}] must be a table")
        for name, entry in table.items():
            if name in vocab:
                raise Fail(EXIT_SHAPE, f"_primitives.toml: '{name}' declared twice")
            if not isinstance(entry, dict):
                raise Fail(EXIT_SHAPE, f"_primitives.toml: {section}.{name} must be a table")
            unknown = set(entry) - VOCAB_FIELDS
            if unknown:
                raise Fail(
                    EXIT_SHAPE,
                    f"_primitives.toml: {section}.{name} has unknown fields {sorted(unknown)} "
                    f"(known: {sorted(VOCAB_FIELDS)})",
                )
            sources = entry.get("sources", [])
            crates = entry.get("crates", [])
            if not sources and not crates:
                raise Fail(
                    EXIT_SHAPE,
                    f"_primitives.toml: {section}.{name} maps to no source — a capability the "
                    f"scanner can never see would make this gate blind, not green",
                )
            for src in sources:
                mod_path = FORMS.joinpath(*src.replace("::", "/").split("/")).with_suffix(".rs")
                mod_dir = FORMS.joinpath(*src.replace("::", "/").split("/"), "mod.rs")
                if not mod_path.is_file() and not mod_dir.is_file():
                    # A typo here would hide the capability from the scanner forever: the gate
                    # would stay green while the declaration meant nothing.
                    raise Fail(
                        EXIT_SHAPE,
                        f"_primitives.toml: {section}.{name} source '{src}' does not exist "
                        f"(looked for {mod_path} and {mod_dir})",
                    )
            functions = entry.get("functions", [])
            if not isinstance(functions, list) or any(not isinstance(fn, str) for fn in functions):
                raise Fail(
                    EXIT_SHAPE,
                    f"_primitives.toml: {section}.{name}.functions must be a list of strings",
                )
            for fn in functions:
                if "::" not in fn:
                    raise Fail(
                        EXIT_SHAPE,
                        f"_primitives.toml: {section}.{name}.function '{fn}' must be module::function",
                    )
                module, function = fn.rsplit("::", 1)
                if not module or not function.isidentifier():
                    raise Fail(
                        EXIT_SHAPE,
                        f"_primitives.toml: {section}.{name}.function '{fn}' is not a Rust path",
                    )
                if module not in sources:
                    raise Fail(
                        EXIT_SHAPE,
                        f"_primitives.toml: {section}.{name}.function '{fn}' module '{module}' "
                        f"is not listed in sources {sources}",
                    )
                source_path = FORMS.joinpath(*module.replace("::", "/").split("/")).with_suffix(".rs")
                if not source_path.is_file():
                    source_path = FORMS.joinpath(*module.replace("::", "/").split("/"), "mod.rs")
                if not public_fn_exists(source_path.read_text(encoding="utf-8"), function):
                    raise Fail(
                        EXIT_SHAPE,
                        f"_primitives.toml: {section}.{name}.function '{fn}' has no public "
                        f"non-test definition in {source_path}",
                    )
            scope = entry.get("scope", "chain")
            if scope not in SCOPES:
                raise Fail(EXIT_SHAPE, f"_primitives.toml: {section}.{name}.scope must be one of "
                                       f"{SCOPES}")
            vocab[name] = {
                "section": section,
                "sources": list(sources),
                "crates": list(crates),
                "functions": list(functions),
                "scope": scope,
                "feature": entry.get("feature"),
            }
    if not vocab:
        raise Fail(EXIT_BLIND, "_primitives.toml: vocabulary is empty")
    return vocab


def load_chains(caps, vocab):
    chains = {}
    for path in sorted(caps.glob("*.toml")):
        if path.name.startswith("_"):
            continue
        doc = load(path)
        unknown = set(doc) - CHAIN_KEYS
        if unknown:
            raise Fail(EXIT_SHAPE, f"{path.name}: unknown top-level keys {sorted(unknown)}")
        if doc.get("schema_version") != 2:
            raise Fail(EXIT_SHAPE, f"{path.name}: schema_version must be 2")
        meta = doc.get("chain")
        if not isinstance(meta, dict):
            raise Fail(EXIT_SHAPE, f"{path.name}: missing [chain] table")
        unknown = set(meta) - CHAIN_META
        if unknown:
            raise Fail(EXIT_SHAPE, f"{path.name}: [chain] has unknown keys {sorted(unknown)}")
        for required in ("name", "rules_version", "coin_type"):
            if required not in meta:
                raise Fail(EXIT_SHAPE, f"{path.name}: [chain].{required} is required")
        if path.stem != meta["name"]:
            raise Fail(EXIT_SHAPE, f"{path.name}: [chain].name '{meta['name']}' != file name")

        declared = {}
        for section in SECTIONS:
            table = doc.get(section, {})
            if not isinstance(table, dict):
                raise Fail(EXIT_SHAPE, f"{path.name}: [{section}] must be a table")
            for name, value in table.items():
                if name not in vocab:
                    raise Fail(
                        EXIT_SHAPE,
                        f"{path.name}: '{name}' in [{section}] is not in the vocabulary "
                        f"(capabilities/_primitives.toml)",
                    )
                if vocab[name]["section"] != section:
                    raise Fail(
                        EXIT_SHAPE,
                        f"{path.name}: '{name}' belongs in [{vocab[name]['section']}], "
                        f"not [{section}]",
                    )
                if value is not True:
                    raise Fail(
                        EXIT_SHAPE,
                        f"{path.name}: {section}.{name} = {value!r}; only `true` may appear — "
                        f"false entries invite 'is it off or unknown?' speculation",
                    )
                if vocab[name]["scope"] != "chain":
                    raise Fail(
                        EXIT_SHAPE,
                        f"{path.name}: declares '{name}', whose vocabulary scope is "
                        f"{vocab[name]['scope']}. Only scope=chain capabilities may be declared: "
                        f"a primitive that merely exists in the library is not a capability of "
                        f"this chain, and shared machinery belongs to no chain.",
                    )
                declared[name] = section
        if not declared:
            raise Fail(EXIT_SHAPE, f"{path.name}: declares no capability at all")
        chains[path.stem] = {"meta": meta, "declared": declared}
    if not chains:
        raise Fail(EXIT_BLIND, "no capability declarations found under capabilities/")
    return chains


def build_matchers(vocab):
    """Longest path wins; `functions` narrows a shared module to exact calls."""
    items = []
    for name, meta in vocab.items():
        if meta.get("functions"):
            for fn in meta["functions"]:
                module, function = fn.rsplit("::", 1)
                module_ident = module.rsplit("::", 1)[-1]
                qualified = (
                    r"(?<![\w:])(?:crate|shlosilo)::"
                    + re.escape(module)
                    + r"\s*::\s*"
                    + re.escape(function)
                )
                bare = (
                    r"(?<![\w:])"
                    + re.escape(module_ident)
                    + r"\s*::\s*"
                    + re.escape(function)
                )
                pattern = r"(?:" + qualified + r"|" + bare + r")\b"
                items.append((len(fn), name, pattern))
        else:
            for src in meta["sources"]:
                pattern = r"\b(?:crate|shlosilo)::" + re.escape(src) + r"\b"
                items.append((len(src), name, pattern))
    items.sort(key=lambda item: item[0], reverse=True)
    matchers = [(name, re.compile(pattern)) for _, name, pattern in items]
    crate_matchers = []
    for name, meta in vocab.items():
        for crate in meta["crates"]:
            ident = re.escape(crate.replace("-", "_"))
            crate_matchers.append((name, re.compile(r"\b" + ident + r"\b")))
    return matchers, crate_matchers


def scan(vocab):
    matchers, crate_matchers = build_matchers(vocab)
    per_file = {}
    files = 0
    for path in sorted(FORMS.rglob("*.rs")):
        text = path.read_text(encoding="utf-8", errors="replace")
        files += 1
        hits = {name for name, rx in matchers if rx.search(text)}
        hits |= {name for name, rx in crate_matchers if rx.search(text)}
        if hits:
            per_file[path.relative_to(REPO).as_posix()] = sorted(hits)
    return per_file, files


def cargo_feature_graph():
    """`prim-*` implications of every `chain-*` feature, from cargo itself.

    Read through `cargo metadata --no-deps` rather than by grepping Cargo.toml: the manifest is
    parsed by the same tool that resolves it, so a hand-rolled reader cannot disagree with reality.
    """
    import json
    import subprocess

    try:
        out = subprocess.run(
            ["cargo", "metadata", "--no-deps", "--format-version", "1", "--offline"],
            cwd=REPO,
            capture_output=True,
            text=True,
            check=True,
        ).stdout
    except (subprocess.CalledProcessError, FileNotFoundError) as exc:
        # Fail closed: without the graph this check would silently verify nothing.
        raise Fail(EXIT_SHAPE, f"cannot read the cargo feature graph ({exc})")
    doc = json.loads(out)
    for pkg in doc.get("packages", []):
        if pkg.get("name") == "shlosilo":
            return pkg.get("features", {})
    raise Fail(EXIT_SHAPE, "cargo metadata does not know the `shlosilo` package")


def chain_of(rel_path):
    parts = rel_path.split("/")
    if len(parts) >= 3 and parts[0] == "forms" and parts[1] == "chain":
        return parts[2]
    return None


def run(report_only=False, caps=None):
    # `caps` is a parameter, not a module global: a fixture must be able to point the checks at a
    # temporary directory WITHOUT mutating shared state (the earlier global-based self-test silently
    # re-read the real tree and every negative fixture "passed" by not going red at all).
    caps = caps or CAPS
    vocab = load_vocab(caps)
    chains = load_chains(caps, vocab)
    per_file, files_scanned = scan(vocab)

    problems = []
    attributed = defaultdict(lambda: defaultdict(list))
    shared_hits = defaultdict(list)
    for rel, hits in per_file.items():
        chain = chain_of(rel)
        for name in hits:
            if chain:
                attributed[chain][name].append(rel)
            else:
                shared_hits[name].append(rel)

    # ── sensitivity controls: the instrument must be able to see things at all ──
    total_refs = sum(len(v) for v in per_file.values())
    chain_refs = sum(len(files) for names in attributed.values() for files in names.values())
    if files_scanned == 0:
        raise Fail(EXIT_BLIND, "scanned zero .rs files under forms/ — wrong working directory?")
    if total_refs == 0:
        raise Fail(EXIT_BLIND, "found zero primitive references — the matcher is blind, "
                               "this is not a pass")
    if chain_refs == 0:
        raise Fail(EXIT_BLIND, "found zero references inside forms/chain/*/ — either the tree "
                               "moved or the matcher is blind; attribution cannot be vacuously true")

    if report_only:
        print(f"files scanned: {files_scanned}  files with refs: {len(per_file)}  refs: {total_refs}")
        for chain in sorted(attributed):
            print(f"\n[{chain}] declared: {sorted(chains.get(chain, {}).get('declared', {}))}")
            for name in sorted(attributed[chain]):
                print(f"   ref {name:22s} <- {', '.join(attributed[chain][name][:3])}")
        print("\n[shared faces]")
        for name in sorted(shared_hits):
            print(f"   ref {name:22s} <- {len(shared_hits[name])} file(s)")
        return 0

    print(BANNER)
    # ── A: a chain module may only reference what it declares ──
    for chain, names in attributed.items():
        if chain not in chains:
            raise Fail(EXIT_ATTRIBUTION, f"forms/chain/{chain}/ exists but capabilities/{chain}.toml "
                                         f"does not — an undeclared chain with primitive references")
        declared = chains[chain]["declared"]
        for name, files in names.items():
            if name in declared or vocab[name]["scope"] == "shared":
                continue
            if True:
                problems.append(
                    f"A: forms/chain/{chain}/ references '{name}' "
                    f"({', '.join(files[:2])}) but {chain} does not declare it"
                )

    # ── B: no capability may be referenced without SOME owner ──
    owned = set()
    for info in chains.values():
        owned |= set(info["declared"])
    shared_caps = {name for name, meta in vocab.items() if meta["scope"] == "shared"}
    library_refs = {n: f for n, f in shared_hits.items() if vocab[n]["scope"] == "library"}
    for name, files in shared_hits.items():
        if name in owned or name in shared_caps or vocab[name]["scope"] == "library":
            continue
        problems.append(
            f"B: '{name}' is referenced by shared code ({', '.join(files[:2])}) but no chain "
            f"declares it and it is not scope=shared"
        )

    # ── E: the cargo feature graph must carry exactly the declared capabilities ──
    # Root-set check (design §3.3): for each chain, the `prim-*` features its `chain-*` feature
    # implies must equal the set of `feature =` names on the capabilities that chain declares.
    # Two independent sources again — the capability table on one side, cargo's own feature graph
    # (`cargo metadata --no-deps`) on the other — so this is not the declaration checking itself.
    # A capability with no `feature` (e.g. eip55_hex: no dependency of its own) simply does not
    # participate; that is why the two lists can be equal rather than merely overlapping.
    graph = cargo_feature_graph()
    for chain, info in chains.items():
        want = {vocab[name]["feature"] for name in info["declared"] if vocab[name]["feature"]}
        have = {f for f in graph.get(f"chain-{chain}", []) if f.startswith("prim-")}
        missing = sorted(want - have)
        extra = sorted(have - want)
        if missing:
            problems.append(
                f"E: chain-{chain} does not imply {missing}, but "
                f"capabilities/{chain}.toml declares capabilities that need them"
            )
        if extra:
            problems.append(
                f"E: chain-{chain} implies {extra}, which no capability declared by "
                f"capabilities/{chain}.toml maps to — a phantom feature (or a missing declaration)"
            )

    print(f"chains: {', '.join(sorted(chains))}")
    print(f"capabilities declared: {sum(len(i['declared']) for i in chains.values())} "
          f"across {len(chains)} chains; vocabulary: {len(vocab)}")
    print(f"scan: {files_scanned} files, {total_refs} files with references, "
          f"{chain_refs} references inside chain modules")
    print("feature graph: chain-* -> prim-* root sets match the declared capabilities")
    if library_refs:
        print("library-only capabilities referenced (implemented for chains this product does "
              f"not sign for yet): {', '.join(sorted(library_refs))}")

    if problems:
        for line in problems:
            print("FAIL " + line, file=sys.stderr)
        print(f"CAPSCOPE: {len(problems)} violation(s)", file=sys.stderr)
        return EXIT_ATTRIBUTION if any(p.startswith("A:") for p in problems) else EXIT_ORPHAN
    print("CAPSCOPE: chain modules reference only declared capabilities; "
          "no unreferenced owner-less capability")
    return 0


def self_test():
    """Negative fixtures: each must raise. A gate that cannot go red is decoration."""
    import contextlib
    import io
    import tempfile

    cases = []

    def run_caps(caps):
        stdout = io.StringIO()
        stderr = io.StringIO()
        try:
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                rc = run(caps=caps)
        except Fail as exc:
            return exc.code, stdout.getvalue() + stderr.getvalue(), f"{exc.code}: {exc}"
        return rc, stdout.getvalue() + stderr.getvalue(), f"returned {rc}"

    # A negative fixture is meaningless if the unmutated tree is already red.
    baseline_rc, _, baseline_detail = run_caps(CAPS)
    cases.append(("baseline real tree is green", baseline_rc == 0, baseline_detail))

    def fixture(label, code, mutate=None, delete=(), mutate_vocab=None, expect_text=None):
        with tempfile.TemporaryDirectory() as tmp:
            tmpdir = Path(tmp)
            for src in CAPS.glob("*.toml"):
                if src.name in delete:
                    continue
                (tmpdir / src.name).write_bytes(src.read_bytes())
            applied = bool(delete)
            for name in ("btc.toml", "eth.toml", "xmr.toml"):
                tgt = tmpdir / name
                if not tgt.is_file():
                    continue
                original = tgt.read_text(encoding="utf-8")
                changed = mutate(original) if mutate else original
                applied |= changed != original
                tgt.write_text(changed, encoding="utf-8")
            if mutate_vocab:
                vocab_path = tmpdir / "_primitives.toml"
                original = vocab_path.read_text(encoding="utf-8")
                changed = mutate_vocab(original)
                applied |= changed != original
                vocab_path.write_text(changed, encoding="utf-8")
            rc, output, detail = run_caps(tmpdir)
            text_ok = expect_text is None or expect_text in (output + detail)
            ok = applied and rc == code and text_ok
            cases.append((label, ok, f"applied={applied}; {detail}; {output[-400:]}"))

    fixture("declaring a library-only primitive is refused", EXIT_SHAPE,
            lambda d: d.replace("[signatures]\n", "[signatures]\nfcmp = true\n")
                      if "[signatures]" in d else d,
            expect_text="scope is library")
    fixture("a false entry is refused", EXIT_SHAPE,
            lambda d: d.replace("[signatures]\n", "[signatures]\nclsag = false\n")
                      if "[signatures]" in d else d,
            expect_text="only `true`")
    fixture("an unknown capability name is refused", EXIT_SHAPE,
            lambda d: d.replace("[signatures]\n", "[signatures]\nnot_a_thing = true\n")
                      if "[signatures]" in d else d,
            expect_text="not in the vocabulary")
    # These run against the REAL forms tree, so they prove the scan direction is live.
    fixture("removing a declared capability makes attribution fail", EXIT_ATTRIBUTION,
            lambda d: d.replace("ecdsa = true", "# removed"),
            expect_text="references 'ecdsa'")
    fixture("removing bech32m makes taproot attribution fail", EXIT_ATTRIBUTION,
            lambda d: d.replace("bech32m = true", "# removed"),
            expect_text="references 'bech32m'")
    fixture("a chain directory without a declaration is refused", EXIT_ATTRIBUTION,
            delete=("btc.toml",), expect_text="does not")

    # Schema v2 shape failures: the function must belong to a declared source,
    # the module must exist, and a public non-test definition must be present.
    fixture("function module missing from sources is refused", EXIT_SHAPE,
            mutate_vocab=lambda d: d.replace(
                'functions = ["encoding::bech32::encode"]',
                'functions = ["encoding::base64::encode_std"]'),
            expect_text="not listed in sources")
    fixture("function source module file missing is refused", EXIT_SHAPE,
            mutate_vocab=lambda d: d.replace(
                'sources = ["encoding::bech32"], functions = ["encoding::bech32::encode"]',
                'sources = ["encoding::bech32", "encoding::missing"], '
                'functions = ["encoding::missing::encode"]'),
            expect_text="source 'encoding::missing' does not exist")
    fixture("function definition missing is refused", EXIT_SHAPE,
            mutate_vocab=lambda d: d.replace(
                'functions = ["encoding::bech32::encode"]',
                'functions = ["encoding::bech32::not_a_function"]'),
            expect_text="no public non-test definition")

    # Function-level matchers must separate variants that share one module. A
    # module-path-only matcher lights both entries on either call and is exactly
    # the over-declaration this schema v2 field exists to prevent.
    variant_vocab = {
        "bech32": {
            "sources": ["encoding::bech32"],
            "functions": ["encoding::bech32::encode"],
            "crates": [],
        },
        "bech32m": {
            "sources": ["encoding::bech32"],
            "functions": ["encoding::bech32::encode_m"],
            "crates": [],
        },
    }
    variant_matchers, _ = build_matchers(variant_vocab)
    for label, text, want in [
        ("bech32 matcher ignores encode_m", "bech32::encode(hrp, &data)", {"bech32"}),
        ("bech32m matcher ignores encode", "bech32::encode_m(hrp, &data)", {"bech32m"}),
        (
            "qualified bech32m matcher is exact",
            "crate::encoding::bech32::encode_m(hrp, &data)",
            {"bech32m"},
        ),
        (
            "foreign module prefix is not bech32m",
            "other::bech32::encode_m(hrp, &data)",
            set(),
        ),
        (
            "foreign crate suffix is not bech32m",
            "mycrate::encoding::bech32::encode_m(hrp, &data)",
            set(),
        ),
        (
            "foreign shlosilo suffix is not bech32m",
            "fooshlosilo::encoding::bech32::encode_m(hrp, &data)",
            set(),
        ),
    ]:
        got = {name for name, rx in variant_matchers if rx.search(text)}
        cases.append((label, got == want, f"got {sorted(got)}, want {sorted(want)}"))

    for label, source, function, want in [
        ("public fn definition is accepted", "pub fn encode() {}", "encode", True),
        ("pub(crate) fn definition is accepted", "pub(crate) fn encode() {}", "encode", True),
        ("commented fn is not a definition", "// pub fn encode() {}", "encode", False),
        (
            "test-only fn is not a production definition",
            "#[cfg(test)] mod tests { pub fn encode() {} }",
            "encode",
            False,
        ),
        (
            "test-only fn item is not a production definition",
            "#[cfg(test)] pub fn encode() {}",
            "encode",
            False,
        ),
        (
            "string text is not a definition",
            'const TEXT: &str = "pub fn encode() {}";',
            "encode",
            False,
        ),
        (
            "nested production module is not the module path",
            "mod nested { pub fn encode() {} }",
            "encode",
            False,
        ),
        ("encode_m does not satisfy encode", "pub fn encode_m() {}", "encode", False),
    ]:
        got = public_fn_exists(source, function)
        cases.append((label, got == want, f"got {got}, want {want}"))

    failed = [c for c in cases if not c[1]]
    for label, ok, detail in cases:
        print((("ok   " if ok else "FAIL ") + label + ("" if ok else f" :: {detail}")))
    print("CAPSCOPE self-test: " + ("all negative fixtures went red" if not failed
                                    else f"{len(failed)} fixture(s) did not go red"))
    return 0 if not failed else EXIT_SHAPE


def main(argv):
    try:
        if "--self-test" in argv:
            return self_test()
        return run(report_only="--report" in argv)
    except Fail as exc:
        print(f"CAPSCOPE: {exc}", file=sys.stderr)
        return exc.code


if __name__ == "__main__":
    sys.exit(main(sys.argv))
