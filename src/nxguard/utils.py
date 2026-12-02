"""Lightweight JS/TS helpers: comment stripping, brace matching, function bodies, taint."""
from __future__ import annotations

import re
from dataclasses import dataclass


def strip_comments(src: str) -> str:
    """Blank out // and /* */ comments, keeping offsets and line numbers intact.

    String and template literals are respected so URLs like "http://x" survive.
    """
    out = list(src)
    i, n = 0, len(src)
    while i < n:
        c = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if c in "'\"`":
            quote = c
            i += 1
            while i < n and src[i] != quote:
                if src[i] == "\\":
                    i += 1
                elif quote == "`" and src[i] == "$" and i + 1 < n and src[i + 1] == "{":
                    depth = 1
                    i += 2
                    while i < n and depth:
                        depth += {"{": 1, "}": -1}.get(src[i], 0)
                        i += 1
                    continue
                elif quote != "`" and src[i] == "\n":
                    break
                i += 1
            i += 1
        elif c == "/" and nxt == "/":
            while i < n and src[i] != "\n":
                out[i] = " "
                i += 1
        elif c == "/" and nxt == "*":
            while i < n and not (src[i] == "*" and i + 1 < n and src[i + 1] == "/"):
                if src[i] != "\n":
                    out[i] = " "
                i += 1
            for j in (i, i + 1):
                if j < n:
                    out[j] = " "
            i += 2
        else:
            i += 1
    return "".join(out)


def mask_strings(src: str) -> str:
    """Replace string contents with spaces so braces inside strings don't confuse matching."""
    out = list(src)
    i, n = 0, len(src)
    while i < n:
        c = src[i]
        if c in "'\"`":
            quote = c
            i += 1
            while i < n and src[i] != quote:
                if src[i] == "\\":
                    out[i] = " "
                    i += 1
                if i < n and src[i] != "\n":
                    out[i] = " "
                elif quote != "`":
                    break
                i += 1
            i += 1
        else:
            i += 1
    return "".join(out)


def line_of(src: str, offset: int) -> int:
    return src.count("\n", 0, offset) + 1


def snippet_at(src: str, offset: int, width: int = 140) -> str:
    start = src.rfind("\n", 0, offset) + 1
    end = src.find("\n", offset)
    end = len(src) if end == -1 else end
    return src[start:end].strip()[:width]


def match_brace(masked: str, open_idx: int) -> int:
    """Index of the brace closing the one at open_idx, or -1."""
    depth = 0
    for i in range(open_idx, len(masked)):
        ch = masked[i]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return i
    return -1


@dataclass
class Func:
    name: str
    params: str
    body: str
    start: int  # offset of the function in the source
    body_start: int  # offset of the body text in the source
    exported: bool


_FUNC_PATTERNS = [
    re.compile(r"(?P<exp>export\s+(?:default\s+)?)?(?:async\s+)?function\s*\*?\s*(?P<name>\w*)\s*\((?P<params>[^)]*)\)[^{;]*\{"),
    re.compile(
        r"(?P<exp>export\s+)?(?:const|let|var)\s+(?P<name>\w+)\s*(?::[^=]+)?=\s*(?:async\s*)?"
        r"(?:function\s*\w*\s*)?\(?(?P<params>[^)=]*?)\)?\s*(?:=>|)\s*(?::\s*[^{=]+)?\{"
    ),
    # class / object methods; params may contain one level of nested parens (decorators)
    re.compile(
        r"(?P<exp>)(?:(?:public|private|protected|static|async)\s+)*(?P<name>[A-Za-z_$][\w$]*)\s*"
        r"\((?P<params>(?:[^()]|\([^()]*\))*)\)\s*(?::\s*[^{;=]+)?\{"
    ),
]

_NOT_FUNCS = {"if", "for", "while", "switch", "catch", "function", "return", "else", "with", "constructor"}


def find_functions(code: str) -> list[Func]:
    """Find function-like bodies using brace matching. Heuristic, not a parser."""
    masked = mask_strings(code)
    funcs: list[Func] = []
    seen: set[int] = set()
    for pat in _FUNC_PATTERNS:
        for m in pat.finditer(masked):
            open_idx = m.end() - 1
            if open_idx in seen or (m.group("name") or "") in _NOT_FUNCS:
                continue
            close = match_brace(masked, open_idx)
            if close == -1:
                continue
            seen.add(open_idx)
            funcs.append(
                Func(
                    name=m.group("name") or "default",
                    params=code[m.start("params") : m.end("params")].strip(),
                    body=code[open_idx : close + 1],
                    start=m.start(),
                    body_start=open_idx,
                    exported=bool(m.group("exp")),
                )
            )
    return funcs


# ---- lightweight taint tracking -------------------------------------------------

REQUEST_SOURCES = re.compile(
    r"\b(searchParams|req\.query|req\.body|req\.params|req\.headers|req\.url|request\.url|"
    r"request\.nextUrl|request\.json|req\.json|request\.formData|request\.text|"
    r"formData|params|headers\(\)|cookies\(\)|@Body|@Query|@Param)\b"
)

# Expressions whose result is no longer attacker-controlled text: character-class stripping,
# URL-encoding, numeric coercion, and schema validation.
_SANITIZERS = re.compile(
    r"\.replace\(\s*/\[\^|encodeURIComponent\(|\b(?:parseInt|parseFloat|Number)\(|"
    r"\.safeParse\(|\b\w*[sS]chema\.parse\("
)

_ASSIGN = re.compile(r"\b(?:const|let|var)\s+(?P<lhs>\{[^}]*\}|\w+)\s*=\s*(?P<rhs>[^;\n]+(?:\n\s+[^;\n]+){0,2})")
_IDENT = re.compile(r"[A-Za-z_$][\w$]*")


def tainted_names(body: str, seed: set[str]) -> set[str]:
    """Names that (transitively) derive from request input within one function."""
    tainted = set(seed)
    for _ in range(4):
        changed = False
        for m in _ASSIGN.finditer(body):
            rhs = m.group("rhs")
            if _SANITIZERS.search(rhs):
                continue
            if REQUEST_SOURCES.search(rhs) or any(re.search(rf"\b{re.escape(t)}\b", rhs) for t in tainted):
                lhs = m.group("lhs")
                names = _IDENT.findall(lhs) if lhs.startswith("{") else [lhs]
                for nm in names:
                    if nm not in tainted:
                        tainted.add(nm)
                        changed = True
        if not changed:
            break
    return tainted


def uses_tainted(expr: str, tainted: set[str]) -> bool:
    if REQUEST_SOURCES.search(expr):
        return True
    return any(re.search(rf"\b{re.escape(t)}\b", expr) for t in tainted)


def param_names(params: str) -> set[str]:
    cleaned = re.sub(r":\s*[^,}=)]+", "", params)
    return {n for n in _IDENT.findall(cleaned) if n not in {"async", "Promise"}}


def call_args(code: str, open_paren: int) -> str:
    """Text between the paren at open_paren and its match (strings preserved)."""
    masked = mask_strings(code)
    depth = 0
    for i in range(open_paren, len(code)):
        if masked[i] == "(":
            depth += 1
        elif masked[i] == ")":
            depth -= 1
            if depth == 0:
                return code[open_paren + 1 : i]
    return code[open_paren + 1 : open_paren + 200]
