"""Python cryptography call sites from the syntax tree (stdlib ``ast``), not from line patterns.

Compared with the regex rules in ``codescan`` this:

- resolves imports and aliases (``from ...asymmetric import rsa as r``; ``from hashlib import md5``), so a call
  is tied to the library it really comes from;
- reads arguments wherever they are, including calls split over several lines, and resolves module-level
  integer constants (``KEY_BITS = 4096``);
- never matches text inside strings, docstrings or comments.

Each usage carries a confidence: ``confirmed`` when the call resolved through an import of a known
cryptographic module, ``pattern`` when only the dotted name matched (the module was not imported in this file,
e.g. passed in or star-imported), and ``inferred`` when the algorithm is deduced from context (RSA from an
RSA padding object). Still no data flow beyond module constants: a key size or curve held in a parameter is
reported as unknown, and generic ``key.sign(...)`` calls are not matched without type information.
"""

from __future__ import annotations

import ast
from collections.abc import Callable
from dataclasses import dataclass

from .algorithms import Algo, classify_group, classify_public_key, classify_symmetric, dh_unknown, ecdh_unknown

C = "cryptography.hazmat.primitives.asymmetric"
CURVES = {
    "SECP256R1": "P-256",
    "SECP384R1": "P-384",
    "SECP521R1": "P-521",
    "SECP224R1": "P-224",
    "SECP256K1": "secp256k1",
    "P-256": "P-256",
    "P-384": "P-384",
    "P-521": "P-521",
    "P256": "P-256",
    "P384": "P-384",
    "P521": "P-521",
    "NIST P-256": "P-256",
    "NIST P-384": "P-384",
    "NIST P-521": "P-521",
    "secp256r1": "P-256",
    "secp384r1": "P-384",
    "secp521r1": "P-521",
    "prime256v1": "P-256",
}


@dataclass(frozen=True)
class Call:
    """What the rule builders can see of one call."""

    node: ast.Call | ast.AST
    args: list[ast.AST]
    kwargs: dict[str, ast.AST]
    consts: dict[str, object]

    def arg(self, pos: int, name: str) -> ast.AST | None:
        """Keyword ``name`` or positional ``pos``."""
        if name in self.kwargs:
            return self.kwargs[name]
        return self.args[pos] if pos < len(self.args) else None

    def value(self, pos: int, name: str) -> object | None:
        """Literal value of an argument, following module-level constants."""
        a = self.arg(pos, name)
        if isinstance(a, ast.Constant):
            return a.value
        if isinstance(a, ast.Name):
            return self.consts.get(a.id)
        return None

    def int(self, pos: int, name: str) -> int | None:
        """Integer argument, or None."""
        v = self.value(pos, name)
        return v if isinstance(v, int) and not isinstance(v, bool) else None

    def curve(self, pos: int, name: str) -> str:
        """Curve name from ``ec.SECP384R1()``, ``ec.SECP384R1`` or a string literal; "" if unknown."""
        a = self.arg(pos, name)
        if isinstance(a, ast.Call):
            a = a.func
        raw = ""
        if isinstance(a, ast.Attribute):
            raw = a.attr
        elif isinstance(a, ast.Name):
            raw = a.id if a.id in CURVES else str(self.consts.get(a.id) or "")
        elif isinstance(a, ast.Constant) and isinstance(a.value, str):
            raw = a.value
        return CURVES.get(raw, CURVES.get(raw.upper(), ""))


# qualified name -> (builder, confidence override or None)
Rule = tuple[Callable[[Call], Algo], str | None]


def _ec_key(pos: int, name: str) -> Callable[[Call], Algo]:
    return lambda c: classify_public_key("ec", None, c.curve(pos, name) or "unknown")


def _hashlib_new(c: Call) -> Algo | None:
    v = c.value(0, "name")
    key = {"md5": "md5", "md4": "md4", "sha1": "sha1", "sha-1": "sha1"}.get(str(v).lower()) if isinstance(v, str) else None
    return classify_symmetric(key) if key else None


def _oqs(c: Call) -> Algo | None:
    v = c.value(0, "alg_name")
    return classify_public_key(v) if isinstance(v, str) and v.upper().startswith(("ML-", "SLH-")) else None


RULES: dict[str, Rule] = {
    f"{C}.rsa.generate_private_key": (lambda c: classify_public_key("rsa", c.int(1, "key_size")), None),
    f"{C}.ec.generate_private_key": (_ec_key(0, "curve"), None),
    f"{C}.ec.derive_private_key": (_ec_key(1, "curve"), None),
    f"{C}.ec.ECDSA": (lambda c: classify_public_key("ec", None, "unknown"), None),
    f"{C}.ec.ECDH": (lambda c: ecdh_unknown(), None),
    f"{C}.dsa.generate_private_key": (lambda c: classify_public_key("dsa", c.int(0, "key_size")), None),
    # keys built from their numbers (JWK/COSE/SSH import): the algorithm is fixed by the class
    f"{C}.rsa.RSAPublicNumbers": (lambda c: classify_public_key("rsa"), None),
    f"{C}.rsa.RSAPrivateNumbers": (lambda c: classify_public_key("rsa"), None),
    f"{C}.dsa.DSAPublicNumbers": (lambda c: classify_public_key("dsa"), None),
    f"{C}.dsa.DSAPrivateNumbers": (lambda c: classify_public_key("dsa"), None),
    f"{C}.dh.generate_parameters": (
        lambda c: classify_group(f"DH{c.int(1, 'key_size')}") if c.int(1, "key_size") else dh_unknown(),
        None,
    ),
    f"{C}.ed25519.Ed25519PrivateKey.generate": (lambda c: classify_public_key("ed25519"), None),
    f"{C}.ed448.Ed448PrivateKey.generate": (lambda c: classify_public_key("ed448"), None),
    f"{C}.x25519.X25519PrivateKey.generate": (lambda c: classify_group("x25519"), None),
    f"{C}.x448.X448PrivateKey.generate": (lambda c: classify_group("x448"), None),
    f"{C}.padding.PKCS1v15": (lambda c: classify_public_key("rsa"), "inferred"),
    f"{C}.padding.PSS": (lambda c: classify_public_key("rsa"), "inferred"),
    f"{C}.padding.OAEP": (lambda c: classify_public_key("rsa"), "inferred"),
    "cryptography.hazmat.primitives.hashes.SHA1": (lambda c: classify_symmetric("sha1"), None),
    "cryptography.hazmat.primitives.hashes.MD5": (lambda c: classify_symmetric("md5"), None),
    "hashlib.md5": (lambda c: classify_symmetric("md5"), None),
    "hashlib.sha1": (lambda c: classify_symmetric("sha1"), None),
    "hashlib.new": (_hashlib_new, None),
    "Crypto.PublicKey.RSA.generate": (lambda c: classify_public_key("rsa", c.int(0, "bits")), None),
    "Crypto.PublicKey.ECC.generate": (_ec_key(99, "curve"), None),
    "Crypto.Cipher.DES.new": (lambda c: classify_symmetric("des"), None),
    "Crypto.Hash.MD4.new": (lambda c: classify_symmetric("md4"), None),
    "cryptography.hazmat.primitives.ciphers.algorithms.TripleDES": (lambda c: classify_symmetric("3des"), None),
    "cryptography.hazmat.primitives.ciphers.algorithms.ARC4": (lambda c: classify_symmetric("rc4"), None),
    "cryptography.hazmat.decrepit.ciphers.algorithms.TripleDES": (lambda c: classify_symmetric("3des"), None),
    "cryptography.hazmat.decrepit.ciphers.algorithms.ARC4": (lambda c: classify_symmetric("rc4"), None),
    "Crypto.Cipher.DES3.new": (lambda c: classify_symmetric("3des"), None),
    "Crypto.Cipher.ARC4.new": (lambda c: classify_symmetric("rc4"), None),
    "oqs.KeyEncapsulation": (_oqs, None),
    "oqs.Signature": (_oqs, None),
}
for _n in (44, 65, 87):
    for _kind in ("PublicKey", "PrivateKey"):
        for _m in ("from_public_bytes", "from_private_bytes", "from_seed_bytes", "generate"):
            RULES[f"{C}.mldsa.MLDSA{_n}{_kind}.{_m}"] = ((lambda c, n=_n: classify_public_key(f"ML-DSA-{n}")), None)
for _n in (512, 768, 1024):
    for _kind in ("PublicKey", "PrivateKey"):
        for _m in ("from_public_bytes", "from_private_bytes", "from_seed_bytes", "generate"):
            RULES[f"{C}.mlkem.MLKEM{_n}{_kind}.{_m}"] = ((lambda c, n=_n: classify_group(f"MLKEM{n}")), None)
for _mod, _cls, _build in (
    ("ed25519", "Ed25519", lambda c: classify_public_key("ed25519")),
    ("ed448", "Ed448", lambda c: classify_public_key("ed448")),
    ("x25519", "X25519", lambda c: classify_group("x25519")),
    ("x448", "X448", lambda c: classify_group("x448")),
):
    RULES[f"{C}.{_mod}.{_cls}PublicKey.from_public_bytes"] = (_build, None)
    RULES[f"{C}.{_mod}.{_cls}PrivateKey.from_private_bytes"] = (_build, None)
# dotted tails that identify a rule when the module was not imported in the file ("pattern" confidence)
SHORT: dict[str, str] = {".".join(q.split(".")[-2:]): q for q in RULES}


def _normalise(mod: str) -> str:
    return "Crypto" + mod[len("Cryptodome") :] if mod.startswith("Cryptodome") else mod


def _imports(tree: ast.Module) -> dict[str, str]:
    """Local name -> fully qualified module/attribute, from every import in the file."""
    names: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                full = _normalise(a.name)
                if a.asname:
                    names[a.asname] = full
                else:
                    top = full.split(".")[0]
                    names.setdefault(top, top)
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            mod = _normalise(node.module)
            for a in node.names:
                if a.name != "*":
                    names[a.asname or a.name] = f"{mod}.{a.name}"
    return names


def _constants(tree: ast.Module) -> dict[str, object]:
    """Module-level ``NAME = <literal>`` assignments."""
    out: dict[str, object] = {}
    for node in tree.body:
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant):
            for t in node.targets:
                if isinstance(t, ast.Name):
                    out[t.id] = node.value.value
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and isinstance(node.value, ast.Constant):
            out[node.target.id] = node.value.value
    return out


def _dotted(node: ast.AST) -> list[str] | None:
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return parts[::-1]
    return None


def _resolve(node: ast.AST, imports: dict[str, str]) -> tuple[str, str] | None:
    """(rule key, confidence) for a function or attribute reference, or None."""
    parts = _dotted(node)
    if not parts:
        return None
    root = parts[0]
    if root in imports:
        q = ".".join([imports[root], *parts[1:]])
        return (q, "confirmed") if q in RULES else None
    text = ".".join(parts)
    for short, q in SHORT.items():
        if text == short or text.endswith("." + short):
            return q, "pattern"
    return None


HMAC_FUNCS = {"hmac.new", "hmac.digest", "hmac.HMAC"}


def _hmac_args(calls: list[ast.Call], imports: dict[str, str]) -> set[int]:
    """ids of the nodes passed as the hash to hmac.new / hmac.digest / hmac.HMAC (positional 3rd or digestmod=)."""
    out: set[int] = set()
    for c in calls:
        parts = _dotted(c.func)
        if not parts or parts[0] not in imports:
            continue
        if ".".join([imports[parts[0]], *parts[1:]]) not in HMAC_FUNCS:
            continue
        if len(c.args) >= 3:
            out.add(id(c.args[2]))
        out.update(id(k.value) for k in c.keywords if k.arg == "digestmod")
    return out


def scan_python(source: str, path: str = "<memory>") -> list[tuple[int, str, Algo, str, str]] | None:
    """Crypto call sites as (line, api text, algorithm, confidence, note); None if the file does not parse."""
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return None
    imports, consts = _imports(tree), _constants(tree)
    lines = source.splitlines()
    hits: dict[tuple[int, int], tuple[int, str, Algo, str, str]] = {}
    callee_ids: set[int] = set()
    calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call)]
    for n in calls:
        callee_ids.add(id(n.func))
    hmac_ids = _hmac_args(calls, imports)
    parent: dict[int, ast.AST] = {}
    for n in ast.walk(tree):
        for ch in ast.iter_child_nodes(n):
            parent[id(ch)] = n

    def outer_call(n: ast.AST) -> int | None:
        """id of the outermost call expression containing ``n`` within its statement (None outside any call)."""
        top = None
        cur = parent.get(id(n))
        while cur is not None and not isinstance(cur, ast.stmt):
            if isinstance(cur, ast.Call):
                top = id(cur)
            cur = parent.get(id(cur))
        return top

    per_stmt: set[tuple[int, str]] = set()
    inferred: list[tuple[tuple[int, str], tuple[int, int], tuple[int, str, Algo, str, str]]] = []
    # hashes.SHA1 is also used uncalled (as a class passed to a constructor), so attribute references count too
    refs = [n for n in ast.walk(tree) if isinstance(n, ast.Attribute | ast.Name) and id(n) not in callee_ids]
    candidates = [(n, n.func, n.args, {k.arg: k.value for k in n.keywords if k.arg}) for n in calls] + [
        (n, n, [], {}) for n in refs
    ]
    # source order, so the per-statement de-duplication below keeps the first (outermost-left) report
    candidates.sort(key=lambda c: (c[0].lineno, c[0].col_offset))
    for node, func, args, kwargs in candidates:
        res = _resolve(func, imports)
        if not res:
            continue
        key, conf = res
        if node is func and not key.startswith(("cryptography.hazmat.primitives.hashes.", "hashlib.md5", "hashlib.sha1")):
            # an uncalled reference only counts for hash classes and constructors passed as a value:
            # hashes.SHA1 given to a constructor, hashlib.sha1 given to hmac.new(key, msg, hashlib.sha1) / digestmod=
            continue
        build, override = RULES[key]
        call = Call(node, list(args), kwargs, consts)
        algo = build(call)
        if algo is None:
            continue
        note = ""
        if key.startswith("hashlib."):
            flag = kwargs.get("usedforsecurity")
            if isinstance(flag, ast.Constant) and flag.value is False:
                note = "usedforsecurity=False"
            elif id(node) in hmac_ids:
                note = "hmac"
        if override == "inferred":
            conf = "inferred"
            note = note or "algorithm inferred from an RSA padding object"
        line = node.lineno
        text = (lines[line - 1].strip() if 0 < line <= len(lines) else key)[:120]
        top = outer_call(node)
        if conf == "inferred" and top is not None:
            inferred.append(((top, algo.name), (line, node.col_offset), (line, text, algo, conf, note)))
            continue
        if top is not None:
            per_stmt.add((top, algo.name))
        hits.setdefault((line, node.col_offset), (line, text, algo, conf, note))
    for once, pos, hit in inferred:
        # an algorithm inferred from a padding object is dropped when the same call expression already reports
        # it directly: RSAPublicNumbers(...).public_key().verify(sig, msg, padding.PKCS1v15(), ...) is one RSA use
        if once not in per_stmt:
            hits.setdefault(pos, hit)
    _literal_hits(tree, lines, hits)
    return [hits[k] for k in sorted(hits)]


def _docstring_ids(tree: ast.Module) -> set[int]:
    ids: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Module | ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef) and node.body:
            first = node.body[0]
            if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant) and isinstance(first.value.value, str):
                ids.add(id(first.value))
    return ids


def _literal_hits(tree: ast.Module, lines: list[str], hits: dict) -> None:
    """B11: exact algorithm-name string literals (e.g. a cipher table entry 'TripleDES') as inferred usages.

    Docstrings and f-string fragments are prose, not configuration, so they are skipped, as is a literal naming
    the same algorithm as a direct hit on its line (a different algorithm on that line is still reported).
    """
    from .codescan import classify_literal  # local import: codescan imports this module

    skip = _docstring_ids(tree)
    for node in ast.walk(tree):
        if isinstance(node, ast.JoinedStr):
            skip.update(id(v) for v in node.values)
    direct = {(h[0], h[2].name) for h in hits.values()}
    seen: set[tuple[int, str]] = set()
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Constant) and isinstance(node.value, str)) or id(node) in skip:
            continue
        if len(node.value) > 48:
            continue
        algo = classify_literal(node.value, "python")
        if algo is None or (node.lineno, algo.name) in seen or (node.lineno, algo.name) in direct:
            continue
        seen.add((node.lineno, algo.name))
        text = repr(node.value)
        hits[(node.lineno, node.col_offset)] = (node.lineno, text, algo, "inferred", "algorithm named in a string literal")
