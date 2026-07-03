"""
prdoctor.py — LLM 리뷰 + 정적 분석 결합 리포트 생성기

파이프라인:
  1. analyzer.py 로 결정론적 정적 분석 수행 (항상 같은 결과)
  2. 정적 분석 결과를 컨텍스트로 넣어 LLM에게 '의미론적' 리뷰 요청
     → LLM은 구조적 버그를 다시 찾느라 낭비하지 않고,
       정적 분석이 못 잡는 로직/보안 의미 문제에 집중
  3. 두 결과를 하나의 리뷰 리포트로 병합

사용법:
  export ANTHROPIC_API_KEY=sk-ant-...
  python prdoctor.py samples/buggy_auth.py
"""

import json
import os
import sys

import anthropic

from analyzer import analyze_file

MODEL = os.getenv("ANTHROPIC_MODEL", "claude-sonnet-4-6")

REVIEW_PROMPT = """당신은 시니어 코드 리뷰어입니다. 아래 Python 코드를 리뷰하세요.

이미 정적 분석기가 다음 문제들을 확정적으로 찾았습니다 (다시 언급하지 마세요):
{static_findings}

당신의 역할은 정적 분석기가 잡지 못하는 것들입니다:
- 로직 오류 (의도와 다르게 동작하는 코드)
- 보안 설계 문제 (평문 비밀번호, 예측 가능한 토큰 등 '의미'를 알아야 보이는 것)
- API 오용, 잘못된 알고리즘

반드시 아래 JSON 배열 형식으로만 답하세요. 다른 텍스트를 붙이지 마세요.
[{{"line": <줄번호>, "issue": "<한 문장 설명>", "severity": "error|warning|info"}}]

발견한 문제가 없으면 [] 를 반환하세요.

--- 코드 (줄 번호 포함) ---
{code}
"""


def numbered(code: str) -> str:
    return "\n".join(f"{i+1:4d} | {line}" for i, line in enumerate(code.splitlines()))


def llm_review(code: str, static_findings: list) -> list[dict]:
    client = anthropic.Anthropic()  # ANTHROPIC_API_KEY 환경변수 사용
    static_text = "\n".join(f"- line {f.line}: [{f.rule}] {f.message}" for f in static_findings) or "(없음)"

    resp = client.messages.create(
        model=MODEL,
        max_tokens=1500,
        messages=[{"role": "user", "content": REVIEW_PROMPT.format(
            static_findings=static_text, code=numbered(code))}],
    )
    text = resp.content[0].text.strip()
    text = text.removeprefix("```json").removeprefix("```").removesuffix("```").strip()
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        print("[경고] LLM 응답 JSON 파싱 실패. 원문:\n", text, file=sys.stderr)
        return []


def main(path: str):
    with open(path, encoding="utf-8") as f:
        code = f.read()

    static_findings = analyze_file(path)
    llm_findings = llm_review(code, static_findings)

    print(f"\n{'='*60}\n  PRDoctor 리뷰 리포트: {path}\n{'='*60}")

    print(f"\n[1] 정적 분석 (결정론적, {len(static_findings)}건)")
    for f in static_findings:
        print("   ", f.pretty())

    print(f"\n[2] LLM 의미론적 리뷰 ({len(llm_findings)}건)")
    for f in llm_findings:
        if not isinstance(f, dict):
            continue
        icon = {"error": "✖", "warning": "⚠", "info": "ℹ"}.get(f.get("severity", "info"), "ℹ")
        print(f"    {icon} line {f.get('line', '?')}: {f.get('issue', '')}")

    print(f"\n[요약] 총 {len(static_findings) + len(llm_findings)}건 "
          f"(정적 {len(static_findings)} + LLM {len(llm_findings)})")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("사용법: python prdoctor.py <파일.py>")
        sys.exit(1)
    if not os.environ.get("ANTHROPIC_API_KEY"):
        print("ANTHROPIC_API_KEY 환경변수를 설정하세요.")
        sys.exit(1)
    main(sys.argv[1])
