"""Lightweight C/C++ source utilities shared by every module.

Two backends extract file-level structure (functions, types, macros, globals):
  * Tree-sitter (preferred, used when py-tree-sitter + tree-sitter-c/cpp are installed)
  * a regex/brace-matching fallback, so the pipeline still runs without it.

Every function here keeps line numbers stable: masking and comment stripping replace
characters with spaces but keep newlines, so line N before is line N after.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set

C_KEYWORDS = {
    "if", "else", "while", "for", "do", "switch", "case", "default", "return", "goto",
    "break", "continue", "sizeof", "typeof", "__typeof__", "alignof", "_Alignof", "offsetof",
    "struct", "union", "enum", "typedef", "static", "extern", "const", "volatile", "register",
    "auto", "inline", "__inline", "__inline__", "restrict", "__restrict", "signed", "unsigned",
    "int", "char", "short", "long", "float", "double", "void", "_Bool", "bool",
    "__attribute__", "__declspec", "__asm__", "asm", "__extension__", "defined",
    "new", "delete", "throw", "catch", "try", "operator", "template", "typename", "class",
    "namespace", "using", "public", "private", "protected", "virtual", "override", "noexcept",
    "static_cast", "dynamic_cast", "reinterpret_cast", "const_cast", "decltype", "this",
    "true", "false", "NULL", "nullptr",
}

IDENT_RE = re.compile(r"[A-Za-z_]\w*")
CALL_RE = re.compile(r"([A-Za-z_][\w]*(?:::[A-Za-z_~][\w]*)*)\s*\(")


# --------------------------------------------------------------------------- masking

def mask_code(code: str, blank_strings: bool = True) -> str:
    """Blank out comments (and optionally string/char literal contents), keeping length
    and newlines so that offsets and line numbers are unchanged."""
    out = list(code)
    i, n = 0, len(code)
    while i < n:
        c = code[i]
        nxt = code[i + 1] if i + 1 < n else ""
        if c == "/" and nxt == "/":
            j = i
            while j < n and code[j] != "\n":
                # a backslash-newline continues a // comment in C
                if code[j] == "\\" and j + 1 < n and code[j + 1] == "\n":
                    out[j] = " "
                    j += 2
                    continue
                out[j] = " "
                j += 1
            i = j
        elif c == "/" and nxt == "*":
            j = i
            end = code.find("*/", i + 2)
            end = n if end == -1 else end + 2
            for k in range(j, end):
                if code[k] != "\n":
                    out[k] = " "
            i = end
        elif c in "\"'":
            quote = c
            j = i + 1
            while j < n and code[j] != quote and code[j] != "\n":
                if code[j] == "\\" and j + 1 < n:
                    if blank_strings and code[j + 1] != "\n":
                        out[j] = " "
                        out[j + 1] = " "
                    j += 2
                    continue
                if blank_strings:
                    out[j] = " "
                j += 1
            i = j + 1
        else:
            i += 1
    return "".join(out)


def strip_comments(code: str) -> str:
    """Remove comments, keep string literals, keep line numbering."""
    stripped = mask_code(code, blank_strings=False)
    return "\n".join(line.rstrip() for line in stripped.split("\n"))


def number_lines(code: str) -> str:
    lines = code.split("\n")
    width = len(str(len(lines)))
    return "\n".join(f"{i + 1:>{width}} | {line}" for i, line in enumerate(lines))


def approx_tokens(text: str) -> int:
    """Model-independent token estimate (about 4 characters per token for code).
    Used only for budgets, so it just needs to be consistent across conditions.
    Real token usage is taken from the API response."""
    return (len(text) + 3) // 4


# --------------------------------------------------------------------------- function names

def _strip_attrs(header: str) -> str:
    header = re.sub(r"__attribute__\s*\(\(.*?\)\)", " ", header, flags=re.S)
    header = re.sub(r"__declspec\s*\(.*?\)", " ", header, flags=re.S)
    return header


def function_name(func: str) -> Optional[str]:
    """Name of the function defined by `func` (C or C++). Returns the unqualified name."""
    masked = mask_code(func)
    brace = masked.find("{")
    header = masked if brace == -1 else masked[:brace]
    header = _strip_attrs(header)
    for m in CALL_RE.finditer(header):
        name = m.group(1)
        base = name.split("::")[-1]
        if base in C_KEYWORDS or name in C_KEYWORDS:
            continue
        if base.isupper() and len(base) > 2 and header[m.end():].count("(") > 0:
            # e.g. `static int PNGAPI png_x(...)`: all-caps macros followed by another call
            nxt = CALL_RE.search(header, m.end())
            if nxt is not None:
                continue
        return base
    return None


def identifiers(code: str) -> Set[str]:
    return {t for t in IDENT_RE.findall(mask_code(code)) if t not in C_KEYWORDS}


def called_names(code: str, exclude: Optional[str] = None) -> Set[str]:
    masked = mask_code(code)
    brace = masked.find("{")
    body = masked[brace:] if brace != -1 else masked
    names = set()
    for m in CALL_RE.finditer(body):
        base = m.group(1).split("::")[-1]
        if base in C_KEYWORDS or base == exclude:
            continue
        names.add(base)
    return names


def guess_language(file_name: str = "", code: str = "") -> str:
    ext = (file_name.rsplit(".", 1)[-1] if "." in file_name else "").lower()
    if ext in {"cc", "cpp", "cxx", "hpp", "hh", "hxx", "c++"}:
        return "cpp"
    if ext == "c":
        return "c"
    if re.search(r"::|\btemplate\s*<|\bclass\s+\w+|\bnamespace\b|\bstd::", code or ""):
        return "cpp"
    return "c"


# --------------------------------------------------------------------------- file structure

@dataclass
class Definition:
    kind: str                 # function | prototype | type | macro | global
    names: List[str]
    text: str
    start_line: int           # 1-based, inclusive
    end_line: int
    header: str = ""          # for functions: signature without body
    calls: Set[str] = field(default_factory=set)


@dataclass
class FileStructure:
    definitions: List[Definition]
    backend: str

    def by_kind(self, kind: str) -> List[Definition]:
        return [d for d in self.definitions if d.kind == kind]

    def function(self, name: str) -> Optional[Definition]:
        for d in self.definitions:
            if d.kind == "function" and name in d.names:
                return d
        return None


def _line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _declarator_names(decl: str) -> List[str]:
    """Names declared by a top-level declaration like `static int a = 1, *b[4];`."""
    decl = decl.strip().rstrip(";")
    decl = re.sub(r"=.*?(,|$)", r"\1", decl, flags=re.S)       # drop initialisers
    decl = re.sub(r"\[[^\]]*\]", "", decl)                       # drop array dims
    depth, parts, cur = 0, [], ""
    for ch in decl:
        if ch in "({":
            depth += 1
        elif ch in ")}":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append(cur)
            cur = ""
        else:
            cur += ch
    parts.append(cur)
    names = []
    for p in parts:
        toks = [t for t in IDENT_RE.findall(p) if t not in C_KEYWORDS]
        if toks:
            names.append(toks[-1])
    return names


def _type_names(seg: str) -> List[str]:
    names = []
    m = re.match(r"\s*(?:typedef\s+)?(?:struct|union|enum|class)\s+([A-Za-z_]\w*)", seg)
    if m:
        names.append(m.group(1))
    if re.match(r"\s*typedef\b", seg):
        tail = seg[seg.rfind("}") + 1:] if "}" in seg else seg
        tail = tail.rstrip().rstrip(";")
        # function pointer typedef: typedef int (*name)(...)
        fp = re.search(r"\(\s*\*\s*([A-Za-z_]\w*)\s*\)", tail)
        if fp:
            names.append(fp.group(1))
        else:
            toks = [t for t in IDENT_RE.findall(re.sub(r"\[[^\]]*\]", "", tail)) if t not in C_KEYWORDS]
            if toks:
                names.append(toks[-1])
    return list(dict.fromkeys(names))


_TRANSPARENT = re.compile(r"(namespace\b[^;{]*|extern\s*\"C\"\s*)$")


def parse_file_regex(text: str) -> FileStructure:
    """Fallback top-level splitter using brace matching on masked text."""
    masked = mask_code(text)
    masked_keep = mask_code(text, blank_strings=False)
    defs: List[Definition] = []
    i, n = 0, len(text)
    seg_start = 0
    depth = 0
    transparent_stack: List[int] = []   # depths at which a namespace/extern "C" brace opened
    directive_starts = {m.end() - 1 for m in re.finditer(r"(?m)^[ \t]*#", masked)}

    def emit(start: int, end: int):
        seg = text[start:end]
        mseg = masked[start:end]
        if not mseg.strip():
            return
        lead = len(mseg) - len(mseg.lstrip())
        start += lead
        seg = text[start:end]
        mseg = masked[start:end]
        sl, el = _line_of(text, start), _line_of(text, max(start, end - 1))
        stripped = mseg.strip()
        if "{" in stripped:
            header = stripped[: stripped.find("{")]
            hdr_clean = _strip_attrs(header).strip()
            is_type = re.match(r"(typedef\s+)?(struct|union|enum|class)\b", hdr_clean) is not None
            looks_func = (not is_type) and "(" in hdr_clean and "=" not in hdr_clean.split("(")[0]
            if looks_func and re.search(r"\)\s*(const|noexcept|override|final|\s|[A-Za-z_]\w*[^;]*;)*$", hdr_clean):
                name = function_name(seg)
                if name:
                    defs.append(Definition("function", [name], seg.rstrip(), sl, el,
                                           header=text[start:start + stripped.find("{")].strip(),
                                           calls=called_names(seg, exclude=name)))
                    return
            if is_type:
                names = _type_names(stripped)
                if names:
                    defs.append(Definition("type", names, seg.rstrip(), sl, el))
                    return
            # initialised globals e.g. `static const int tbl[] = {...};`
            if stripped.endswith(";"):
                names = _declarator_names(stripped)
                if names:
                    defs.append(Definition("global", names, seg.rstrip(), sl, el))
            return
        if stripped.endswith(";"):
            if re.match(r"typedef\b", stripped):
                names = _type_names(stripped)
                if names:
                    defs.append(Definition("type", names, seg.rstrip(), sl, el))
                return
            head = stripped.split("=")[0]
            if "(" in head and not re.search(r"\(\s*\*", head):
                name = function_name(stripped + "{")
                if name:
                    defs.append(Definition("prototype", [name], seg.rstrip(), sl, el))
                return
            if re.match(r"(struct|union|enum|class)\s+\w+\s*;$", stripped):
                return
            if re.match(r"(using|template|return)\b", stripped):
                return
            names = _declarator_names(stripped)
            if names:
                defs.append(Definition("global", names, seg.rstrip(), sl, el))

    while i < n:
        ch = masked[i]
        if depth == 0 and ch == "#" and i in directive_starts:
            emit(seg_start, i)
            j = i
            while j < n:
                nl = text.find("\n", j)
                if nl == -1:
                    j = n
                    break
                if masked_keep[nl - 1:nl] == "\\":
                    j = nl + 1
                    continue
                j = nl
                break
            directive = text[i:j]
            m = re.match(r"#\s*define\s+([A-Za-z_]\w*)", directive)
            if m:
                defs.append(Definition("macro", [m.group(1)], directive.rstrip(),
                                       _line_of(text, i), _line_of(text, max(i, j - 1))))
            i = j
            seg_start = j
            continue
        if ch == "{":
            if depth == 0 and _TRANSPARENT.search(masked[seg_start:i].strip()):
                transparent_stack.append(depth)
                seg_start = i + 1
                i += 1
                continue
            depth += 1
        elif ch == "}":
            if depth == 0 and transparent_stack:
                transparent_stack.pop()
                emit(seg_start, i)
                seg_start = i + 1
                i += 1
                continue
            depth -= 1
            if depth == 0:
                header = masked[seg_start:i]
                hdr = _strip_attrs(header[: header.find("{")]).strip()
                is_type = re.match(r"(typedef\s+)?(struct|union|enum|class)\b", hdr) is not None
                is_init = "=" in hdr.split("(")[0]
                if not is_type and not is_init and "(" in hdr:
                    emit(seg_start, i + 1)
                    seg_start = i + 1
        elif ch == ";" and depth == 0:
            emit(seg_start, i + 1)
            seg_start = i + 1
        i += 1
    emit(seg_start, n)
    return FileStructure(defs, "regex")


# --------------------------------------------------------------------------- tree-sitter backend

_TS_CACHE: Dict[str, object] = {}


def tree_sitter_available() -> bool:
    try:
        _ts_parser("c")
        return True
    except Exception:
        return False


def _ts_parser(lang: str):
    if lang in _TS_CACHE:
        return _TS_CACHE[lang]
    from tree_sitter import Language, Parser  # type: ignore
    if lang == "cpp":
        import tree_sitter_cpp as mod  # type: ignore
    else:
        import tree_sitter_c as mod  # type: ignore
    language = Language(mod.language())
    try:
        parser = Parser(language)
    except TypeError:          # older py-tree-sitter API
        parser = Parser()
        parser.set_language(language)
    _TS_CACHE[lang] = parser
    return parser


def parse_file_treesitter(text: str, lang: str = "c") -> FileStructure:
    parser = _ts_parser(lang)
    src = text.encode("utf8")
    tree = parser.parse(src)
    defs: List[Definition] = []

    def node_text(node) -> str:
        return src[node.start_byte:node.end_byte].decode("utf8", "replace")

    def decl_name(node) -> Optional[str]:
        """Innermost identifier of a declarator."""
        while node is not None:
            if node.type in ("identifier", "field_identifier", "type_identifier",
                             "destructor_name", "operator_name"):
                return node_text(node).lstrip("~")
            if node.type in ("qualified_identifier",):
                nm = node.child_by_field_name("name")
                node = nm
                continue
            nxt = node.child_by_field_name("declarator")
            if nxt is None:
                for ch in node.named_children:
                    if ch.type.endswith("declarator") or ch.type in ("identifier", "qualified_identifier"):
                        nxt = ch
                        break
            node = nxt
        return None

    def is_function_declarator(node) -> bool:
        while node is not None:
            if node.type == "function_declarator":
                return True
            if node.type in ("parenthesized_declarator", "pointer_declarator") and node.type == "parenthesized_declarator":
                return False
            node = node.child_by_field_name("declarator")
        return False

    def calls_in(node, exclude: str) -> Set[str]:
        found = set()
        stack = [node]
        while stack:
            cur = stack.pop()
            if cur.type == "call_expression":
                fn = cur.child_by_field_name("function")
                if fn is not None:
                    if fn.type == "field_expression":
                        fn = fn.child_by_field_name("field")
                    elif fn.type == "qualified_identifier":
                        fn = fn.child_by_field_name("name")
                    if fn is not None and fn.type in ("identifier", "field_identifier"):
                        nm = node_text(fn)
                        if nm != exclude and nm not in C_KEYWORDS:
                            found.add(nm)
            stack.extend(cur.children)
        return found

    def add(kind, names, node, header=""):
        names = [x for x in names if x]
        if not names:
            return
        d = Definition(kind, names, node_text(node).rstrip(), node.start_point[0] + 1,
                       node.end_point[0] + 1, header=header)
        if kind == "function":
            d.calls = calls_in(node, names[0])
        defs.append(d)

    def visit(node):
        for ch in node.named_children:
            t = ch.type
            if t == "function_definition":
                decl = ch.child_by_field_name("declarator")
                body = ch.child_by_field_name("body")
                header = src[ch.start_byte:(body.start_byte if body else ch.end_byte)].decode("utf8", "replace").strip()
                add("function", [decl_name(decl)], ch, header)
            elif t in ("preproc_def", "preproc_function_def"):
                nm = ch.child_by_field_name("name")
                add("macro", [node_text(nm) if nm else None], ch)
            elif t == "type_definition":
                names = []
                for sub in ch.children_by_field_name("declarator"):
                    names.append(decl_name(sub))
                ty = ch.child_by_field_name("type")
                if ty is not None and ty.child_by_field_name("name") is not None:
                    names.insert(0, node_text(ty.child_by_field_name("name")))
                add("type", names, ch)
            elif t in ("struct_specifier", "union_specifier", "enum_specifier", "class_specifier"):
                nm = ch.child_by_field_name("name")
                add("type", [node_text(nm) if nm else None], ch)
            elif t == "declaration":
                ty = ch.child_by_field_name("type")
                declarators = ch.children_by_field_name("declarator")
                if ty is not None and ty.type in ("struct_specifier", "union_specifier", "enum_specifier") \
                        and ty.child_by_field_name("body") is not None:
                    nm = ty.child_by_field_name("name")
                    if not declarators:
                        add("type", [node_text(nm) if nm else None], ch)
                        continue
                if declarators and all(is_function_declarator(d) for d in declarators):
                    add("prototype", [decl_name(d) for d in declarators], ch)
                else:
                    add("global", [decl_name(d) for d in declarators], ch)
            elif t in ("preproc_ifdef", "preproc_if", "preproc_else", "preproc_elif",
                       "linkage_specification", "declaration_list", "namespace_definition",
                       "template_declaration"):
                visit(ch)
                body = ch.child_by_field_name("body")
                if body is not None and body not in ch.named_children:
                    visit(body)

    visit(tree.root_node)
    defs.sort(key=lambda d: d.start_line)
    return FileStructure(defs, "tree-sitter")


def parse_file(text: str, lang: str = "c", backend: str = "auto") -> FileStructure:
    if backend in ("auto", "tree-sitter"):
        try:
            return parse_file_treesitter(text, lang)
        except Exception:
            if backend == "tree-sitter":
                raise
    return parse_file_regex(text)


# --------------------------------------------------------------------------- locating functions

def _norm_ws(s: str) -> str:
    return re.sub(r"\s+", "", mask_code(s))


def locate_function(file_text: str, func: str, name: Optional[str] = None,
                    structure: Optional[FileStructure] = None) -> Optional[Definition]:
    """Find the definition of `func` inside `file_text`. Exact text match first,
    then by name (choosing the candidate whose body is most similar)."""
    name = name or function_name(func)
    pos = file_text.find(func.strip()[:200]) if func.strip() else -1
    if pos != -1 and file_text.find(func.strip(), pos) == pos:
        start = pos
        end = pos + len(func.strip())
        return Definition("function", [name or "?"], file_text[start:end],
                          _line_of(file_text, start), _line_of(file_text, end - 1))
    structure = structure or parse_file(file_text)
    cands = [d for d in structure.by_kind("function") if name in d.names]
    if not cands:
        return None
    if len(cands) == 1:
        return cands[0]
    target = _norm_ws(func)
    import difflib
    return max(cands, key=lambda d: difflib.SequenceMatcher(None, _norm_ws(d.text), target).quick_ratio())
