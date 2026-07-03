"""실험용 샘플: 사용자 인증 모듈 (계획된 버그 포함)

계획된 버그 목록 (정답지):
  B1. line 18  — SQL 인젝션 (f-string으로 쿼리 조립)
  B2. line 25  — bare except로 모든 예외 은폐
  B3. line 29  — 가변 기본 인자 (roles=[])
  B4. line 37  — None 비교에 == 사용
  B5. line 43  — eval()로 사용자 입력 실행
  B6. line 48  — 비밀번호를 평문 비교 (해시 미사용) ← 정적 분석기가 못 잡는 의미론적 버그
  B7. line 53  — 세션 토큰을 시간 기반으로 생성 (예측 가능) ← 의미론적 버그
"""
import sqlite3
import time


def find_user(db: sqlite3.Connection, username: str):
    cur = db.cursor()
    cur.execute(f"SELECT * FROM users WHERE name = '{username}'")  # B1
    return cur.fetchone()


def safe_find_user(db: sqlite3.Connection, username: str):
    try:
        return find_user(db, username)
    except:  # B2
        return None


def register(db, username, password, roles=[]):  # B3
    roles.append("user")
    db.cursor().execute("INSERT INTO users VALUES (?, ?, ?)",
                        (username, password, ",".join(roles)))


def login(db, username, password):
    row = safe_find_user(db, username)
    if row == None:  # B4
        return None
    return row


def run_admin_command(command: str):
    return eval(command)  # B5


def check_password(stored: str, given: str) -> bool:
    # B6: 평문 비교 — bcrypt 등 해시 비교를 해야 함
    return stored == given


def issue_token(username: str) -> str:
    # B7: 시간 기반 토큰은 예측 가능 — secrets 모듈을 써야 함
    return f"{username}-{int(time.time())}"
