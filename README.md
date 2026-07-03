# PRDoctor-mini

LLM 코드 리뷰의 비결정성을 측정하고 Tree-sitter 기반 정적 분석으로 보완하는 실험 프로토타입.
동아리 학술지 글 「AI 코드 리뷰는 믿을 수 있을까?」의 실험 코드.

## 핵심 발견 요약

- 계획된 버그 7개는 LLM이 temperature 0/1 모두 10/10 발견 (상한 효과).
- 반면 계획하지 않은 실제 인증 우회 버그는 t=1.0에서 5/10, t=0.0에서 1/10만 발견.
- temperature를 낮추면 리뷰가 정확해지는 게 아니라 '같은 버그를 일관되게 놓치는' 쪽으로 갈 수 있음.

## 구성

| 파일 | 역할 |
|---|---|
| `analyzer.py` | Tree-sitter 기반 미니 정적 분석기 (규칙 7개, 결정론적) |
| `prdoctor.py` | 정적 분석 + LLM 의미론적 리뷰 결합 리포트 |
| `experiment.py` | LLM 리뷰 반복 실험. 발견율 표를 자동 생성 (온도 비교·오탐 측정 지원) |
| `analyze_extra.py` | 계획 외 발견의 실행 간 변동 집계 (학술지 표 2 재현 스크립트) |
| `samples/buggy_auth.py` | 계획된 버그 7개가 심긴 실험용 코드 (정답지 포함) |
| `samples/clean_auth.py` | 버그를 고친 대조군 (오탐 측정용) |
| `results/` | 재현에 사용한 실험 결과 JSON (buggy t1/t0, clean t1) |

## 설치

```bash
pip install -r requirements.txt
export ANTHROPIC_API_KEY=sk-ant-...
export ANTHROPIC_MODEL=claude-sonnet-4-6   # 생략 시 기본값
```

## 실험 절차 (학술지 4장용)

```bash
# 0. 정적 분석기 단독 확인 (API 키 불필요)
python analyzer.py samples/buggy_auth.py     # 5건
python analyzer.py samples/clean_auth.py     # 0건이어야 정상

# 1. 본 실험: temperature 비교 (표 2개 생성)
python experiment.py samples/buggy_auth.py --runs 10 --temperature 1.0
python experiment.py samples/buggy_auth.py --runs 10 --temperature 0.0

# 2. 오탐(환각) 측정: 정상 코드에 대한 지적 건수
python experiment.py samples/clean_auth.py --runs 10 --clean

# 3. 결합 리뷰 데모 (6장 스크린샷용)
python prdoctor.py samples/buggy_auth.py

# 4. 표 2 재현: 계획 외 발견의 실행 간 변동 집계
python analyze_extra.py results/*.json
```

결과는 `experiment_result_<파일명>_t<온도>.md` 로 저장되며, 표를 학술지에 그대로 붙여넣으면 됨.
`results/` 에 이미 담긴 JSON으로 표 2는 API 호출 없이 바로 재현할 수 있음.

## 실험 환경

- Python 3.12
- tree-sitter 0.26.0
- tree-sitter-python 0.25.0
- anthropic SDK
- 모델: claude-sonnet-4-6

## 주의

실행 시 Anthropic API 비용 발생. 전체 재현 비용은 약 $0.5 미만.

## 실험 설계 노트

- **발견 판정 기준**: 줄 번호(±허용 오차) AND 관련 키워드 포함. 줄 번호만 맞고 엉뚱한 내용을 말한 경우는 발견으로 인정하지 않음.
- **정적 분석기 결과**: 표에 가정으로 박지 않고, 매 실행 `analyze_file()`의 실제 결과를 정답지와 매칭해 계산함.
- **JSON 형식 위반**: LLM이 지정된 JSON 형식을 깨뜨린 실행은 0건으로 처리하되 횟수를 별도 기록 — 출력 형식 안정성 자체도 실험 결과의 일부.
- **B1–B5 vs B6–B7**: 전자는 구조적 패턴이 뚜렷해 규칙으로 잡기 쉽고, 후자는 함수 이름·보안 맥락 해석이 필요함. 단 "원리적으로 불가능"은 아님 — 규칙을 정교화하면 커버리지는 넓어짐.

## License — MIT

이 저장소는 MIT License로 배포됩니다. 자세한 내용은 [LICENSE](LICENSE) 참고.
