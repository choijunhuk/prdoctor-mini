"""
analyzer.py — Tree-sitter 기반 미니 정적 분석기
PRDoctor 프로토타입의 '결정론적(deterministic) 분석' 파트.

LLM과 달리 같은 코드에 대해 항상 같은 결과를 낸다는 점이 핵심.
사용법:
    python analyzer.py samples/buggy_auth.py
"""

from dataclasses import dataclass, asdict
import json
import sys

import tree_sitter_python as tspython
from tree_sitter import Language, Parser

PY_LANGUAGE = Language(tspython.language())
parser = Parser(PY_LANGUAGE)

MAX_FUNCTION_LINES = 50
MAX_NESTING_DEPTH = 4

# 중첩 깊이 계산 시 카운트할 블록 노드들
NESTING_NODES = {
    "if_statement", "for_statement", "while_statement",
    "with_statement", "try_statement", "match_statement",
}


@dataclass
class Finding:
    rule: str        # 규칙 ID
    severity: str    # error | warning | info
    line: int        # 1-based 줄 번호
    message: str

    def pretty(self) -> str:
        icon = {"error": "✖", "warning": "⚠", "info": "ℹ"}[self.severity]
        return f"{icon} [{self.rule}] line {self.line}: {self.message}"


def _text(node, src: bytes) -> str:
    return src[node.start_byte:node.end_byte].decode("utf-8", errors="replace")


def _walk(node):
    """모든 노드를 DFS로 순회하는 제너레이터."""
    yield node
    for child in node.children:
        yield from _walk(child)


# ---------------------------------------------------------------------------
# 규칙들 — 각 규칙은 (root, src) -> list[Finding]
# ---------------------------------------------------------------------------

def check_long_function(root, src) -> list[Finding]:
    """R001: 함수가 너무 길면 리뷰/테스트가 어려워진다."""
    out = []
    for node in _walk(root):
        if node.type == "function_definition":
            lines = node.end_point[0] - node.start_point[0] + 1
            if lines > MAX_FUNCTION_LINES:
                name_node = node.child_by_field_name("name")
                name = _text(name_node, src) if name_node else "<anonymous>"
                out.append(Finding(
                    "R001-long-function", "warning", node.start_point[0] + 1,
                    f"함수 '{name}'이(가) {lines}줄입니다 (기준 {MAX_FUNCTION_LINES}줄). 분리를 고려하세요."))
    return out


def check_nesting_depth(root, src) -> list[Finding]:
    """R002: 깊은 중첩은 인지 복잡도를 높인다."""
    out = []

    def depth_of(node, depth=0):
        if node.type in NESTING_NODES:
            depth += 1
            if depth == MAX_NESTING_DEPTH + 1:  # 임계 초과 최초 지점만 보고
                out.append(Finding(
                    "R002-deep-nesting", "warning", node.start_point[0] + 1,
                    f"중첩 깊이가 {depth}입니다 (기준 {MAX_NESTING_DEPTH}). 조기 반환(early return) 등으로 평탄화하세요."))
        for child in node.children:
            depth_of(child, depth)

    depth_of(root)
    return out


def check_bare_except(root, src) -> list[Finding]:
    """R003: bare except는 KeyboardInterrupt까지 삼켜서 버그를 숨긴다."""
    out = []
    for node in _walk(root):
        if node.type == "except_clause":
            # 'except' 키워드와 ':' 사이에 예외 타입이 없는 경우
            has_type = any(
                c.type not in ("except", ":", "block", "comment")
                for c in node.children
            )
            if not has_type:
                out.append(Finding(
                    "R003-bare-except", "error", node.start_point[0] + 1,
                    "bare except는 모든 예외를 무차별 포획합니다. 구체적 예외 타입을 지정하세요."))
    return out


def check_mutable_default(root, src) -> list[Finding]:
    """R004: 가변 기본 인자는 호출 간 상태가 공유되는 고전적 버그."""
    out = []
    for node in _walk(root):
        if node.type == "default_parameter":
            value = node.child_by_field_name("value")
            if value is not None and value.type in ("list", "dictionary", "set"):
                out.append(Finding(
                    "R004-mutable-default", "error", node.start_point[0] + 1,
                    f"가변 객체({value.type})를 기본 인자로 사용했습니다. None으로 두고 함수 안에서 초기화하세요."))
    return out


def check_eval_exec(root, src) -> list[Finding]:
    """R005: eval/exec는 임의 코드 실행 취약점의 대표 패턴."""
    out = []
    for node in _walk(root):
        if node.type == "call":
            fn = node.child_by_field_name("function")
            if fn is not None and _text(fn, src) in ("eval", "exec"):
                out.append(Finding(
                    "R005-eval-exec", "error", node.start_point[0] + 1,
                    f"{_text(fn, src)}() 사용은 임의 코드 실행 위험이 있습니다."))
    return out


def check_sql_fstring(root, src) -> list[Finding]:
    """R006: f-string으로 조립한 SQL을 execute()에 넘기면 SQL 인젝션 위험."""
    out = []
    for node in _walk(root):
        if node.type != "call":
            continue
        fn = node.child_by_field_name("function")
        if fn is None or not _text(fn, src).endswith("execute"):
            continue
        args = node.child_by_field_name("arguments")
        if args is None:
            continue
        for arg in args.children:
            if arg.type == "string" and _text(arg, src).startswith(("f\"", "f'")):
                sql_kw = ("select", "insert", "update", "delete", "drop")
                if any(k in _text(arg, src).lower() for k in sql_kw):
                    out.append(Finding(
                        "R006-sql-injection", "error", arg.start_point[0] + 1,
                        "f-string으로 조립한 SQL을 실행합니다. 파라미터 바인딩(?, %s)을 사용하세요."))
    return out


def check_none_comparison(root, src) -> list[Finding]:
    """R007: None 비교는 ==가 아니라 is를 사용해야 한다."""
    out = []
    for node in _walk(root):
        if node.type == "comparison_operator":
            child_types = [c.type for c in node.children]
            operators = {_text(c, src) for c in node.children if c.type in ("==", "!=")}
            if "none" in child_types and operators & {"==", "!="}:
                out.append(Finding(
                    "R007-none-comparison", "info", node.start_point[0] + 1,
                    "None 비교는 '== / !=' 대신 'is / is not'을 사용하세요."))
    return out


ALL_CHECKS = [
    check_long_function,
    check_nesting_depth,
    check_bare_except,
    check_mutable_default,
    check_eval_exec,
    check_sql_fstring,
    check_none_comparison,
]


def analyze(source: str) -> list[Finding]:
    src = source.encode("utf-8")
    tree = parser.parse(src)
    findings: list[Finding] = []
    for check in ALL_CHECKS:
        findings.extend(check(tree.root_node, src))
    findings.sort(key=lambda f: f.line)
    return findings


def analyze_file(path: str) -> list[Finding]:
    with open(path, encoding="utf-8") as f:
        return analyze(f.read())


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("사용법: python analyzer.py <파일.py> [--json]")
        sys.exit(1)

    findings = analyze_file(sys.argv[1])

    if "--json" in sys.argv:
        print(json.dumps([asdict(f) for f in findings], ensure_ascii=False, indent=2))
    else:
        print(f"=== 정적 분석 결과: {sys.argv[1]} ({len(findings)}건) ===")
        for f in findings:
            print(" ", f.pretty())
        if not findings:
            print("  발견된 문제 없음")
