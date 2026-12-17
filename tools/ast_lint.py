#!/usr/bin/env python3
"""Static rule 4 lint for applications and the SDK, plus verify2 import isolation.

The amount check is deliberately conservative and name based: amount-like variables, attributes,
mapping keys, assignments and call results are tainted, and arithmetic or numeric conversion of a
tainted value is rejected. Amount-like names contain one of the tokens in AMOUNT_TOKENS. It does
not infer API schemas, follow functions, or recognise a generically named value; rule 15 is the
runtime backstop. Jinja rejects arithmetic operators and computing numeric filters regardless of
variable names; length/count are accepted for collections but rejected for amount-like inputs.

This is a PoC tripwire, not a proof that arbitrary obfuscated Python cannot perform arithmetic.
"""

from __future__ import annotations

import ast
import re
import sys
import sysconfig
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterable, Iterator, List, Optional, Sequence, Set, Tuple

FORBIDDEN_IMPORTS = frozenset({"hashlib", "hmac", "oqs", "cryptography", "nacl", "rfc8785"})
SECRETS_ALLOWED_NAMES = frozenset({"token_urlsafe", "token_hex", "token_bytes", "compare_digest"})
DYNAMIC_IMPORT_ROOTS = frozenset({"importlib"})
AMOUNT_TOKENS = frozenset(
    {
        "amount",
        "amounts",
        "balance",
        "balances",
        "bond",
        "budget",
        "cost",
        "fee",
        "fees",
        "lien",
        "micros",
        "microunits",
        "payment",
        "payout",
        "price",
        "quote",
        "rebate",
        "royalty",
        "subtotal",
        "total",
    }
)
NUMERIC_CALLS = frozenset({"abs", "Decimal", "float", "int", "max", "min", "round", "sum"})
NUMERIC_FILTERS = frozenset({"abs", "ceil", "float", "floor", "int", "max", "min", "round", "sum"})
COUNT_FILTERS = frozenset({"count", "length"})
COUNT_COLLECTION_TOKENS = frozenset(
    {"contributors", "entries", "items", "legs", "records", "results", "rows"}
)
CRYPTO_CALLS = frozenset(
    {
        "blake2b",
        "blake2s",
        "decap_secret",
        "encap_secret",
        "generate_keypair",
        "hash",
        "sha256",
        "sha512",
        "shake_128",
        "shake_256",
        "sign",
        "sign_with_ctx_str",
        "verify",
    }
)
TEMPLATE_SUFFIXES = frozenset({".html", ".j2", ".jinja", ".jinja2", ".svg", ".txt", ".xml"})


@dataclass(frozen=True)
class Finding:
    """One source finding with a stable boundary-rule identifier."""

    path: str
    line: int
    rule: str
    message: str

    def __str__(self) -> str:
        return f"{self.path}:{self.line}: {self.rule} {self.message}"


def _split_name(name: str) -> Set[str]:
    tokens: Set[str] = set()
    for part in name.split("_"):
        tokens.update(
            token.lower()
            for token in re.findall(r"[A-Z]+(?=[A-Z][a-z]|\d|$)|[A-Z]?[a-z]+|\d+", part)
        )
    return tokens


def _amount_name(name: str) -> bool:
    return bool(_split_name(name) & AMOUNT_TOKENS)


def _dotted_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _dotted_name(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    return ""


def _target_names(node: ast.AST) -> Iterator[str]:
    if isinstance(node, ast.Name):
        yield node.id
    elif isinstance(node, (ast.Tuple, ast.List)):
        for item in node.elts:
            yield from _target_names(item)


def _mapping_amount_key(node: ast.AST) -> bool:
    if isinstance(node, ast.Subscript):
        slice_node = node.slice
        if isinstance(slice_node, ast.Constant) and isinstance(slice_node.value, str):
            return _amount_name(slice_node.value)
    return False


def _amount_expression(node: Optional[ast.AST], tainted: Set[str]) -> bool:
    if node is None:
        return False
    if isinstance(node, ast.Name):
        return node.id in tainted or _amount_name(node.id)
    if isinstance(node, ast.Attribute):
        return _amount_name(node.attr) or _amount_expression(node.value, tainted)
    if isinstance(node, ast.Subscript):
        return _mapping_amount_key(node) or _amount_expression(node.value, tainted)
    if isinstance(node, ast.Call):
        if _amount_name(_dotted_name(node.func)):
            return True
        if (
            isinstance(node.func, ast.Attribute)
            and node.func.attr == "get"
            and node.args
            and isinstance(node.args[0], ast.Constant)
            and isinstance(node.args[0].value, str)
            and _amount_name(node.args[0].value)
        ):
            return True
        return any(
            _amount_expression(value, tainted)
            for value in [*node.args, *(keyword.value for keyword in node.keywords)]
        )
    if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
        return any(_amount_expression(item, tainted) for item in node.elts)
    if isinstance(node, ast.Dict):
        return any(_amount_expression(item, tainted) for item in node.values)
    if isinstance(node, ast.IfExp):
        return _amount_expression(node.body, tainted) or _amount_expression(node.orelse, tainted)
    if isinstance(node, ast.Await):
        return _amount_expression(node.value, tainted)
    return False


def _tainted_names(tree: ast.AST) -> Set[str]:
    tainted = {
        arg.arg
        for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda))
        for arg in [*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs]
        if _amount_name(arg.arg)
    }
    changed = True
    while changed:
        changed = False
        for node in ast.walk(tree):
            targets: Sequence[ast.AST] = []
            value: Optional[ast.AST] = None
            if isinstance(node, ast.Assign):
                targets, value = node.targets, node.value
            elif isinstance(node, ast.AnnAssign):
                targets, value = [node.target], node.value
            elif isinstance(node, ast.NamedExpr):
                targets, value = [node.target], node.value
            elif isinstance(node, (ast.For, ast.AsyncFor)):
                targets, value = [node.target], node.iter
            elif isinstance(node, ast.comprehension):
                targets, value = [node.target], node.iter
            for target in targets:
                for name in _target_names(target):
                    if name not in tainted and (
                        _amount_name(name) or _amount_expression(value, tainted)
                    ):
                        tainted.add(name)
                        changed = True
    return tainted


class _AppVisitor(ast.NodeVisitor):
    def __init__(self, path: str, tree: ast.AST) -> None:
        self.path = path
        self.tainted = _tainted_names(tree)
        self.aliases: Dict[str, str] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.aliases[alias.asname or alias.name.split(".")[0]] = alias.name
            elif isinstance(node, ast.ImportFrom) and node.module:
                for alias in node.names:
                    self.aliases[alias.asname or alias.name] = f"{node.module}.{alias.name}"
        self.findings: List[Finding] = []
        self.annotation_nodes: Set[int] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.AnnAssign):
                self.annotation_nodes.add(id(node.annotation))
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if node.returns is not None:
                    self.annotation_nodes.add(id(node.returns))
                arguments = [
                    *node.args.posonlyargs,
                    *node.args.args,
                    *node.args.kwonlyargs,
                    node.args.vararg,
                    node.args.kwarg,
                ]
                self.annotation_nodes.update(
                    id(argument.annotation)
                    for argument in arguments
                    if argument is not None and argument.annotation is not None
                )

    def visit(self, node: ast.AST):
        if id(node) in self.annotation_nodes:
            return None
        return super().visit(node)

    def add(self, node: ast.AST, rule: str, message: str) -> None:
        self.findings.append(Finding(self.path, getattr(node, "lineno", 1), rule, message))

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            root = alias.name.split(".")[0]
            if root in FORBIDDEN_IMPORTS:
                self.add(node, "R4-CRYPTO", f"forbidden application-side import {alias.name}")
            if root == "secrets" and alias.name != "secrets":
                self.add(node, "R4-CRYPTO", f"secrets exposes no importable submodule {alias.name}")
            if root in DYNAMIC_IMPORT_ROOTS:
                self.add(node, "R4-DYNAMIC", f"dynamic import machinery {alias.name}")
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        module = node.module or ""
        root = module.split(".")[0]
        if root in FORBIDDEN_IMPORTS:
            self.add(node, "R4-CRYPTO", f"forbidden application-side import {module}")
        if root in DYNAMIC_IMPORT_ROOTS:
            self.add(node, "R4-DYNAMIC", f"dynamic import machinery {module}")
        for alias in node.names:
            imported = f"{module}.{alias.name}"
            if root == "secrets" and (
                alias.name == "*" or alias.name not in SECRETS_ALLOWED_NAMES
            ):
                self.add(node, "R4-CRYPTO", f"secrets name {alias.name} is not allowlisted")
            if imported == "zlib.crc32":
                self.add(node, "R4-CRC32", "CRC32 is a protocol-side digest operation here")
            if imported in {"uuid.uuid3", "uuid.uuid5"}:
                self.add(node, "R4-UUID", f"deterministic UUID {alias.name} is forbidden")
            if imported == "socket.AF_UNIX":
                self.add(node, "R4-AF_UNIX", "applications must use the HTTP Local Agent API")
            if alias.name == "*" and root in {"socket", "uuid", "zlib"}:
                self.add(node, "R4-DYNAMIC", f"wildcard import hides restricted names from {root}")
        self.generic_visit(node)

    def visit_Attribute(self, node: ast.Attribute) -> None:
        owner = self.aliases.get(_dotted_name(node.value), _dotted_name(node.value))
        qualified = f"{owner}.{node.attr}" if owner else node.attr
        if qualified == "zlib.crc32":
            self.add(node, "R4-CRC32", "CRC32 is a protocol-side digest operation here")
        if qualified in {"uuid.uuid3", "uuid.uuid5"}:
            self.add(node, "R4-UUID", f"deterministic UUID {node.attr} is forbidden")
        if qualified == "socket.AF_UNIX":
            self.add(node, "R4-AF_UNIX", "applications must use the HTTP Local Agent API")
        if owner == "secrets" and node.attr not in SECRETS_ALLOWED_NAMES:
            self.add(node, "R4-CRYPTO", f"secrets attribute {node.attr} is not allowlisted")
        if node.attr in {"private_key", "secret_key"}:
            self.add(node, "R4-CRYPTO", "secret key material cannot cross the application boundary")
        self.generic_visit(node)

    def visit_Name(self, node: ast.Name) -> None:
        if node.id in {"private_key", "secret_key"}:
            self.add(node, "R4-CRYPTO", "secret key material cannot cross the application boundary")
        self.generic_visit(node)

    def visit_BinOp(self, node: ast.BinOp) -> None:
        if _amount_expression(node.left, self.tainted) or _amount_expression(
            node.right, self.tainted
        ):
            self.add(node, "R4-AMOUNT", "amounts are opaque strings; arithmetic belongs in the node")
        self.generic_visit(node)

    def visit_AugAssign(self, node: ast.AugAssign) -> None:
        if _amount_expression(node.target, self.tainted) or _amount_expression(
            node.value, self.tainted
        ):
            self.add(node, "R4-AMOUNT", "amounts are opaque strings; arithmetic belongs in the node")
        self.generic_visit(node)

    def visit_UnaryOp(self, node: ast.UnaryOp) -> None:
        if isinstance(node.op, (ast.UAdd, ast.USub)) and _amount_expression(
            node.operand, self.tainted
        ):
            self.add(node, "R4-AMOUNT", "signed arithmetic on an opaque amount is forbidden")
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        dotted = _dotted_name(node.func)
        resolved = self.aliases.get(dotted, dotted)
        leaf = dotted.rsplit(".", 1)[-1]
        if leaf in {"__import__", "eval", "exec"} or resolved == "importlib.import_module":
            self.add(node, "R4-DYNAMIC", f"dynamic execution or import {dotted}")
        if leaf in CRYPTO_CALLS:
            self.add(node, "R4-CRYPTO", f"application-side cryptographic operation {dotted}")
        if leaf in {"canonicalise", "canonicalize"}:
            self.add(node, "R4-CANONICAL", "canonicalisation belongs to the protocol node")
        if resolved in {"json.dump", "json.dumps", "json.JSONEncoder"} and any(
            keyword.arg == "sort_keys"
            and isinstance(keyword.value, ast.Constant)
            and keyword.value.value is True
            for keyword in node.keywords
        ):
            self.add(node, "R4-CANONICAL", "sorted-key JSON is not an application canonicaliser")
        if leaf in NUMERIC_CALLS and any(
            _amount_expression(arg, self.tainted) for arg in node.args
        ):
            self.add(node, "R4-AMOUNT", f"numeric conversion or aggregation {dotted} on an amount")
        if dotted == "getattr" and len(node.args) >= 2:
            owner_name = _dotted_name(node.args[0])
            owner = self.aliases.get(owner_name, owner_name)
            attribute = node.args[1]
            attribute_name = attribute.value if isinstance(attribute, ast.Constant) else None
            if owner == "secrets" and attribute_name not in SECRETS_ALLOWED_NAMES:
                self.add(node, "R4-CRYPTO", "dynamic access to a non-allowlisted secrets name")
        self.generic_visit(node)


def lint_python_source(source: str, path: str = "<memory>") -> List[Finding]:
    """Lint one application or SDK Python source string."""
    try:
        tree = ast.parse(source, filename=path)
    except SyntaxError as error:
        return [Finding(path, error.lineno or 1, "R4-SYNTAX", error.msg)]
    visitor = _AppVisitor(path, tree)
    visitor.visit(tree)
    return visitor.findings


def _template_expressions(text: str) -> Iterator[Tuple[int, str]]:
    pattern = re.compile(r"{{(.*?)}}|{%(.*?)%}", re.DOTALL)
    for match in pattern.finditer(text):
        expression = match.group(1) if match.group(1) is not None else match.group(2)
        line = text.count("\n", 0, match.start()) + 1
        yield line, expression


def _without_strings(expression: str) -> str:
    result: List[str] = []
    quote = ""
    escaped = False
    for character in expression:
        if quote:
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == quote:
                quote = ""
            result.append(" ")
        else:
            if character in {"'", '"'}:
                quote = character
                result.append(" ")
            else:
                result.append(character)
    return "".join(result)


def _amount_count_input(expression: str) -> bool:
    base = expression.split("|", 1)[0].strip()
    terminal = re.search(r"([A-Za-z_]\w*)\s*$", base)
    if terminal and _split_name(terminal.group(1)) & COUNT_COLLECTION_TOKENS:
        return False
    return _amount_name(expression)


def lint_jinja_source(source: str, path: str = "<memory>") -> List[Finding]:
    """Reject arithmetic and numeric filters in Jinja interpolation and statement expressions."""
    findings: List[Finding] = []
    for line, expression in _template_expressions(source):
        leading_whitespace_control = expression.startswith("-")
        trailing_whitespace_control = expression.endswith("-")
        cleaned = _without_strings(expression).strip()
        if leading_whitespace_control and cleaned.startswith("-"):
            cleaned = cleaned[1:]
        if trailing_whitespace_control and cleaned.endswith("-"):
            cleaned = cleaned[:-1]
        operator = re.search(r"\*\*|//|[-+*/%]", cleaned)
        if operator:
            findings.append(
                Finding(path, line, "R4-TEMPLATE-ARITH", f"template operator {operator.group(0)}")
            )
        for match in re.finditer(r"\|\s*([A-Za-z_]\w*)", cleaned):
            filter_name = match.group(1)
            amount_count = filter_name in COUNT_FILTERS and _amount_count_input(
                cleaned[: match.start()]
            )
            if filter_name in NUMERIC_FILTERS or amount_count:
                findings.append(
                    Finding(path, line, "R4-TEMPLATE-FILTER", f"numeric filter {filter_name}")
                )
    return findings


def _python_files(root: Path, relative: str) -> Iterable[Path]:
    base = root / relative
    if base.is_dir():
        for path in sorted(base.rglob("*.py")):
            if "__pycache__" not in path.parts:
                yield path


def _is_template(path: Path) -> bool:
    return path.suffix.lower() in TEMPLATE_SUFFIXES or "templates" in path.parts


def lint_ast(root: Path) -> List[Finding]:
    """Run rule 4 over every Python source and Jinja template under apps/ and sdk/."""
    findings: List[Finding] = []
    for plane_dir in ("apps", "sdk"):
        base = root / plane_dir
        if not base.is_dir():
            continue
        for path in sorted(item for item in base.rglob("*") if item.is_file()):
            if "__pycache__" in path.parts:
                continue
            relative = path.relative_to(root).as_posix()
            if path.suffix == ".py":
                findings += lint_python_source(path.read_text(encoding="utf-8"), relative)
            elif _is_template(path):
                findings += lint_jinja_source(path.read_text(encoding="utf-8"), relative)
    return findings


STDLIB_EXTENSION_NAMES = frozenset(
    {
        "_csv",
        "_ctypes",
        "_decimal",
        "_elementtree",
        "_hashlib",
        "_json",
        "_multiprocessing",
        "_socket",
        "_ssl",
        "array",
        "binascii",
        "fcntl",
        "grp",
        "math",
        "mmap",
        "pwd",
        "pyexpat",
        "resource",
        "select",
        "struct",
        "termios",
        "time",
        "unicodedata",
        "zlib",
    }
)


def _stdlib_roots() -> Set[str]:
    roots = set(sys.builtin_module_names) | STDLIB_EXTENSION_NAMES | {"tomllib", "__future__"}
    names = getattr(sys, "stdlib_module_names", None)
    if names is not None:
        return roots | set(names)
    stdlib = Path(sysconfig.get_paths()["stdlib"])
    roots |= {path.stem for path in stdlib.glob("*.py")}
    roots |= {
        path.name
        for path in stdlib.iterdir()
        if path.is_dir() and path.name not in {"site-packages", "dist-packages"}
    }
    for directory in (stdlib, stdlib / "lib-dynload"):
        if directory.is_dir():
            roots |= {
                path.name.split(".", 1)[0]
                for path in directory.iterdir()
                if path.suffix in {".so", ".dylib", ".pyd", ".dll", ".sl"}
            }
    return roots


def lint_verify2_source(source: str, path: str = "<memory>") -> List[Finding]:
    """Require verify2 to use only itself, relative imports and standard-library modules."""
    try:
        tree = ast.parse(source, filename=path)
    except SyntaxError as error:
        return [Finding(path, error.lineno or 1, "R2-VERIFY2-SYNTAX", error.msg)]
    stdlib = _stdlib_roots()
    aliases: Dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                aliases[alias.asname or alias.name.split(".")[0]] = alias.name
        elif isinstance(node, ast.ImportFrom) and node.module:
            for alias in node.names:
                aliases[alias.asname or alias.name] = f"{node.module}.{alias.name}"
    findings: List[Finding] = []
    for node in ast.walk(tree):
        imported: List[Tuple[str, int]] = []
        if isinstance(node, ast.Import):
            imported = [(alias.name, node.lineno) for alias in node.names]
        elif isinstance(node, ast.ImportFrom) and node.level == 0:
            imported = [(node.module or "", node.lineno)]
        for module, line in imported:
            root = module.split(".")[0]
            if root != "wwaa_verify2" and root not in stdlib:
                findings.append(
                    Finding(path, line, "R2-VERIFY2-EXTERNAL", f"non-standard-library import {module}")
                )
        if isinstance(node, ast.Call):
            name = _dotted_name(node.func)
            resolved = aliases.get(name, name)
            if "." in name and name.split(".")[0] in aliases:
                first, remainder = name.split(".", 1)
                resolved = f"{aliases[first]}.{remainder}"
            if resolved in {"__import__", "eval", "exec", "importlib.import_module"}:
                findings.append(
                    Finding(path, node.lineno, "R2-VERIFY2-DYNAMIC", f"dynamic operation {name}")
                )
    return findings


def lint_verify2(root: Path) -> List[Finding]:
    """Run the standard-library-only import check over the independent verifier."""
    findings: List[Finding] = []
    for path in _python_files(root, "protocol/wwaa_verify2"):
        relative = path.relative_to(root).as_posix()
        findings += lint_verify2_source(path.read_text(encoding="utf-8"), relative)
    return findings


def main(argv: Optional[List[str]] = None) -> int:
    """Lint one repository root and print every application and verifier finding."""
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) > 1:
        print("usage: python3 tools/ast_lint.py [repository-root]", file=sys.stderr)
        return 2
    root = Path(args[0] if args else Path(__file__).resolve().parents[1]).resolve()
    findings = [*lint_ast(root), *lint_verify2(root)]
    for finding in findings:
        print(finding)
    if not findings:
        print("AST lint ok: applications, SDK and verify2 satisfy static import/operation rules")
    return int(bool(findings))


if __name__ == "__main__":
    raise SystemExit(main())
