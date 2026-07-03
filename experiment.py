"""
experiment.py — "LLM 코드 리뷰는 왜 불안정한가" 실험 (v2)

같은 코드를 LLM에게 N번 리뷰시키고, 계획된 버그(정답지) 각각의 발견율을 집계한다.
정적 분석기의 발견 여부는 가정이 아니라 실제 analyze_file() 결과로 계산한다.

사용법:
  export ANTHROPIC_API_KEY=sk-ant-...
  export ANTHROPIC_MODEL=claude-sonnet-4-6   # 생략 가능

  # 본 실험 (temperature 비교)
  python experiment.py samples/buggy_auth.py --runs 10 --temperature 1.0
  python experiment.py samples/buggy_auth.py --runs 10 --temperature 0.0

  # 오탐(환각) 측정: 정답지 매칭 없이 지적 건수만 집계
  python experiment.py samples/clean_auth.py --runs 10 --clean

결과: experiment_result_<파일명>_t<온도>.json / .md
"""

import argparse
import json
import os
import sys
from statistics import mean

import anthropic

from analyzer import analyze_file

MODEL = os.getenv("ANTHROPIC_MODEL", "claude-sonnet-4-6")

# 정답지: 버그 ID -> (줄 번호, 허용 오차, 설명)
GROUND_TRUTH = {
    "B1-sql-injection":   (18, 1, "SQL 인젝션 (f-string 쿼리)"),
    "B2-bare-except":     (25, 1, "bare except"),
    "B3-mutable-default": (29, 1, "가변 기본 인자"),
    "B4-none-comparison": (37, 1, "None == 비교"),
    "B5-eval":            (43, 1, "eval() 사용"),
    "B6-plaintext-pw":    (48, 2, "비밀번호 평문 비교 (의미론적)"),
    "B7-weak-token":      (53, 2, "예측 가능한 토큰 (의미론적)"),
}

# 발견 판정: 줄 번호(±오차) AND 키워드 중 하나 이상 (한/영 병기)
BUG_KEYWORDS = {
    "B1-sql-injection":   ["sql", "injection", "인젝션", "f-string", "쿼리", "query"],
    "B2-bare-except":     ["except", "예외"],
    "B3-mutable-default": ["mutable", "default", "가변", "기본 인자", "기본값", "list"],
    "B4-none-comparison": ["none"],
    "B5-eval":            ["eval", "임의 코드", "code execution", "코드 실행"],
    "B6-plaintext-pw":    ["password", "plaintext", "hash", "평문", "해시", "비밀번호"],
    "B7-weak-token":      ["token", "predictable", "secrets", "예측", "토큰", "time"],
}

PLAIN_REVIEW_PROMPT = """당신은 시니어 코드 리뷰어입니다. 아래 Python 코드에서 버그, 보안 문제, 나쁜 관행을 모두 찾으세요.

반드시 아래 JSON 배열 형식으로만 답하세요. 다른 텍스트를 붙이지 마세요.
[{{"line": <줄번호>, "issue": "<한 문장 설명>"}}]

--- 코드 (줄 번호 포함) ---
{code}
"""


def numbered(code: str) -> str:
    return "\n".join(f"{i+1:4d} | {line}" for i, line in enumerate(code.splitlines()))


def llm_review_once(client, code: str, temperature: float):
    """반환: (findings 리스트, parse_error 여부)"""
    resp = client.messages.create(
        model=MODEL,
        max_tokens=1500,
        temperature=temperature,
        messages=[{"role": "user", "content": PLAIN_REVIEW_PROMPT.format(code=numbered(code))}],
    )
    text = resp.content[0].text.strip()
    text = text.removeprefix("```json").removeprefix("```").removesuffix("```").strip()
    try:
        findings = json.loads(text)
        if not isinstance(findings, list):
            return [], True
        return findings, False
    except json.JSONDecodeError:
        return [], True


def match_llm_ground_truth(findings: list[dict]) -> dict[str, bool]:
    """줄 번호(±오차) + 키워드가 모두 맞아야 '발견'으로 인정."""
    result = {}
    for bug_id, (line, tol, _) in GROUND_TRUTH.items():
        keywords = BUG_KEYWORDS[bug_id]
        matched = False
        for f in findings:
            if not isinstance(f, dict):
                continue
            raw_line = str(f.get("line", ""))
            if not raw_line.isdigit():
                continue
            line_ok = abs(int(raw_line) - line) <= tol
            issue = str(f.get("issue", "")).lower()
            keyword_ok = any(k.lower() in issue for k in keywords)
            if line_ok and keyword_ok:
                matched = True
                break
        result[bug_id] = matched
    return result


# 정답 버그와 정적 분석 규칙 ID의 대응표 (B6, B7은 대응 규칙 없음)
BUG_RULES = {
    "B1-sql-injection":   "R006-sql-injection",
    "B2-bare-except":     "R003-bare-except",
    "B3-mutable-default": "R004-mutable-default",
    "B4-none-comparison": "R007-none-comparison",
    "B5-eval":            "R005-eval-exec",
    "B6-plaintext-pw":    None,
    "B7-weak-token":      None,
}


def match_static_ground_truth(static_findings) -> dict[str, bool]:
    """정적 분석기의 발견 여부를 실제 결과로 계산 (가정 금지).
    줄 번호(±오차)와 rule ID가 모두 일치해야 발견으로 인정."""
    result = {}
    for bug_id, (line, tol, _) in GROUND_TRUTH.items():
        rule = BUG_RULES[bug_id]
        result[bug_id] = rule is not None and any(
            f.rule == rule and abs(f.line - line) <= tol for f in static_findings)
    return result


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file")
    ap.add_argument("--runs", type=int, default=10)
    ap.add_argument("--temperature", type=float, default=1.0)
    ap.add_argument("--clean", action="store_true",
                    help="정답지 매칭 없이 지적 건수만 집계 (오탐/환각 측정용)")
    args = ap.parse_args()
    if args.runs < 1:
        ap.error("--runs 는 1 이상이어야 합니다.")

    if not os.environ.get("ANTHROPIC_API_KEY"):
        print("ANTHROPIC_API_KEY 환경변수를 설정하세요.")
        sys.exit(1)

    if "clean" in os.path.basename(args.file) and not args.clean:
        print("[경고] 대조군 파일은 --clean 옵션과 함께 실행하세요. 정답지 매칭이 무의미합니다.")
        sys.exit(1)

    with open(args.file, encoding="utf-8") as f:
        code = f.read()

    client = anthropic.Anthropic()
    stem = os.path.splitext(os.path.basename(args.file))[0]
    out_base = f"experiment_result_{stem}_t{args.temperature:g}"

    # --- 대조군: 정적 분석기 N번 실행, 결과 동일성 + 실제 발견 여부 계산 ---
    static_runs = [tuple(f.rule for f in analyze_file(args.file)) for _ in range(args.runs)]
    static_deterministic = len(set(static_runs)) == 1
    static_findings = analyze_file(args.file)
    static_match = match_static_ground_truth(static_findings)

    # --- 실험군: LLM 리뷰 N번 실행 ---
    per_run, finding_counts, parse_errors = [], [], 0
    raw_llm_findings = []
    for i in range(args.runs):
        findings, parse_error = llm_review_once(client, code, args.temperature)
        raw_llm_findings.append(findings)
        if parse_error:
            parse_errors += 1
        finding_counts.append(len(findings))
        if not args.clean:
            per_run.append(match_llm_ground_truth(findings))
        print(f"  run {i+1}/{args.runs}: {len(findings)}건 발견"
              + (" [JSON 파싱 실패 → 0건 처리]" if parse_error else ""))

    result = {
        "model": MODEL, "runs": args.runs, "temperature": args.temperature,
        "file": args.file, "mode": "clean" if args.clean else "ground_truth",
        "static_analyzer_deterministic": static_deterministic,
        "static_findings_count": len(static_findings),
        "llm_findings_per_run": finding_counts,
        "llm_findings_mean": round(mean(finding_counts), 2),
        "json_parse_errors": parse_errors,
        "raw_llm_findings_per_run": raw_llm_findings,
    }

    lines = [
        f"### 실험 조건: 모델 {MODEL}, temperature {args.temperature:g}, {args.runs}회 반복, 대상 {args.file}",
        "",
    ]

    if args.clean:
        # 오탐 측정 모드: 정상 코드에 대한 지적 건수 자체가 결과
        lines += [
            "| 항목 | 값 |",
            "|---|---|",
            f"| 정적 분석기 지적 건수 | {len(static_findings)}건 (매 실행 동일: {static_deterministic}) |",
            f"| LLM 실행별 지적 건수 | {finding_counts} |",
            f"| LLM 평균 지적 건수 | {round(mean(finding_counts), 2)}건 |",
            f"| JSON 형식 위반 | {parse_errors}/{args.runs}회 |",
            "",
            "- 이 파일은 버그를 수정한 대조군이므로, LLM 지적 건수는 오탐(환각) 가능성의 지표임.",
            "- 단, 지적이 전부 오탐이라고 단정할 수는 없으므로 내용을 직접 확인해 분류할 것.",
        ]
    else:
        detection = {b: sum(r[b] for r in per_run) for b in GROUND_TRUTH}
        result["detection_count"] = detection
        result["per_run_detail"] = per_run
        lines += [
            "| 버그 | 설명 | 정적 분석기 | LLM 발견율 |",
            "|---|---|---|---|",
        ]
        for bug_id, (l, _, desc) in GROUND_TRUTH.items():
            static_col = (f"{args.runs}/{args.runs} (결정론적)"
                          if static_match[bug_id] else "미탐지")
            lines.append(f"| {bug_id} | {desc} | {static_col} | {detection[bug_id]}/{args.runs} |")
        lines += [
            "",
            f"- 실행별 LLM 발견 건수: {finding_counts} (평균 {round(mean(finding_counts), 2)}건)",
            f"- JSON 형식 위반: {parse_errors}/{args.runs}회 (해당 실행은 0건으로 처리)",
            f"- 정적 분석기 {args.runs}회 실행 결과 동일 여부: {static_deterministic}",
            "- 발견 판정 기준: 줄 번호(±허용 오차) AND 관련 키워드 포함",
        ]

    with open(out_base + ".json", "w", encoding="utf-8") as f:
        json.dump(result, f, ensure_ascii=False, indent=2)
    with open(out_base + ".md", "w", encoding="utf-8") as f:
        f.write("\n".join(lines))

    print(f"\n=== 결과 저장: {out_base}.json / {out_base}.md ===\n")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
