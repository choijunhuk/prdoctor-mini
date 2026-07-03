"""
analyze_extra.py — 계획 외 발견의 실행 간 변동 집계 (학술지 표 2 재현 스크립트)

experiment.py 가 저장한 raw_llm_findings_per_run 을 개념 단위로 재집계한다.
사용법:
  python analyze_extra.py experiment_result_buggy_auth_t1.json experiment_result_buggy_auth_t0.json
"""

import json
import re
import sys

# 개념 정의: 이름 -> (줄 범위 or None, 정규식)
# 줄 범위가 있으면 해당 범위의 지적만 인정 (예: '평문 저장'을 B6의 '평문 비교'와 구분)
CONCEPTS = {
    "C1 커밋 누락 (register가 commit 없이 INSERT)":
        (None, r"commit|커밋"),
    "C2 비밀번호 평문 저장 (register 영역)":
        ((28, 33), r"평문|plaintext|해시|hash|암호화"),
    "C3 login이 비밀번호를 검증하지 않음 (인증 우회)":
        (None, r"check_password|비밀번호.*(검증|확인|비교하지|사용하지 않|호출하지 않)|인증에 성공"),
}


def count(path: str) -> dict[str, int]:
    data = json.load(open(path, encoding="utf-8"))
    runs = data["raw_llm_findings_per_run"]
    out = {}
    for name, (line_range, pattern) in CONCEPTS.items():
        hits = 0
        for run in runs:
            for f in run:
                if not isinstance(f, dict):
                    continue
                raw_line = str(f.get("line", ""))
                line = int(raw_line) if raw_line.isdigit() else None
                if line_range and not (line and line_range[0] <= line <= line_range[1]):
                    continue
                if re.search(pattern, str(f.get("issue", "")).lower()):
                    hits += 1
                    break  # 실행당 1회만 인정
        out[name] = hits
    out["_runs"] = data["runs"]
    out["_label"] = f"t={data['temperature']:g}"
    return out


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("사용법: python analyze_extra.py <result.json> [result2.json ...]")
        sys.exit(1)

    results = [count(p) for p in sys.argv[1:]]
    header = "| 계획 외 발견 | " + " | ".join(r["_label"] for r in results) + " |"
    print(header)
    print("|---|" + "---|" * len(results))
    for name in CONCEPTS:
        cells = " | ".join(f"{r[name]}/{r['_runs']}" for r in results)
        print(f"| {name} | {cells} |")
