"""
한화투자증권 모닝미팅 AI 브리핑 - FastAPI 백엔드 v2
SQLite DB + JWT 인증 + Daglo/Claude API
"""

from fastapi import FastAPI, UploadFile, File, Form, HTTPException, Depends
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel
from typing import Optional
import uvicorn
import os
import json
import httpx
import asyncio
import sqlite3
import hashlib
import jwt
from datetime import datetime, timedelta
from pathlib import Path
import logging

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

app = FastAPI(title="Morning Briefing API", version="2.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ──────────────────────────────────────────────
# 설정
# ──────────────────────────────────────────────
JWT_SECRET = os.getenv("JWT_SECRET", "hanwha-morning-briefing-secret-2024")
DB_PATH    = os.getenv("DB_PATH", "briefing.db")

# ──────────────────────────────────────────────
# DB 초기화
# ──────────────────────────────────────────────
def _hash(pw: str) -> str:
    return hashlib.sha256(pw.encode()).hexdigest()

def init_db():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id            INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id       TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            name          TEXT NOT NULL,
            dept          TEXT NOT NULL,
            role          TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS briefings (
            id            INTEGER PRIMARY KEY AUTOINCREMENT,
            meeting_title TEXT,
            department    TEXT,
            date          TEXT,
            published_at  TEXT,
            published_by  TEXT,
            analysts_json TEXT
        );
        CREATE TABLE IF NOT EXISTS api_settings (
            key   TEXT PRIMARY KEY,
            value TEXT NOT NULL DEFAULT ''
        );
    """)

    # 기본 계정 (없으면 삽입)
    demo_users = [
        ("wm001",    _hash("1234"),       "김영업", "WM팀",        "wm"),
        ("wm002",    _hash("1234"),       "이도매", "Wholesale팀", "wm"),
        ("admin001", _hash("admin1234"), "박리서치", "리서치센터",  "admin"),
    ]
    for row in demo_users:
        c.execute(
            "INSERT OR IGNORE INTO users (user_id,password_hash,name,dept,role) VALUES (?,?,?,?,?)",
            row
        )

    # 기본 설정 행
    for key in ("daglo_url", "daglo_key", "daglo_speakers", "claude_key", "prompt_custom"):
        c.execute("INSERT OR IGNORE INTO api_settings (key,value) VALUES (?,'')", (key,))

    conn.commit()
    conn.close()

init_db()

def _db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

# ──────────────────────────────────────────────
# JWT
# ──────────────────────────────────────────────
def _make_token(user_id: str, role: str) -> str:
    payload = {
        "sub": user_id,
        "role": role,
        "exp": datetime.utcnow() + timedelta(hours=24),
    }
    return jwt.encode(payload, JWT_SECRET, algorithm="HS256")

def _decode_token(token: str) -> dict:
    try:
        return jwt.decode(token, JWT_SECRET, algorithms=["HS256"])
    except jwt.ExpiredSignatureError:
        raise HTTPException(401, "토큰이 만료되었습니다.")
    except Exception:
        raise HTTPException(401, "유효하지 않은 토큰입니다.")

# ──────────────────────────────────────────────
# 인증 의존성
# ──────────────────────────────────────────────
security = HTTPBearer(auto_error=False)

def get_current_user(cred: HTTPAuthorizationCredentials = Depends(security)):
    if not cred:
        raise HTTPException(401, "로그인이 필요합니다.")
    payload = _decode_token(cred.credentials)
    conn = _db()
    user = conn.execute("SELECT * FROM users WHERE user_id=?", (payload["sub"],)).fetchone()
    conn.close()
    if not user:
        raise HTTPException(401, "사용자를 찾을 수 없습니다.")
    return dict(user)

def require_admin(user=Depends(get_current_user)):
    if user["role"] != "admin":
        raise HTTPException(403, "관리자 권한이 필요합니다.")
    return user

# ──────────────────────────────────────────────
# 설정 헬퍼
# ──────────────────────────────────────────────
def _get_settings() -> dict:
    conn = _db()
    rows = conn.execute("SELECT key, value FROM api_settings").fetchall()
    conn.close()
    s = {r["key"]: r["value"] for r in rows}
    # 환경변수가 있으면 우선 적용 (Railway 배포 시 사용)
    s["daglo_url"]      = os.getenv("DAGLO_URL",      s.get("daglo_url", ""))
    s["daglo_key"]      = os.getenv("DAGLO_KEY",      s.get("daglo_key", ""))
    s["claude_key"]     = os.getenv("CLAUDE_KEY",     s.get("claude_key", ""))
    s["daglo_speakers"] = int(os.getenv("DAGLO_SPEAKERS", s.get("daglo_speakers") or "4"))
    return s

def _save_settings(data: dict):
    conn = _db()
    for k, v in data.items():
        conn.execute(
            "INSERT OR REPLACE INTO api_settings (key,value) VALUES (?,?)",
            (k, str(v))
        )
    conn.commit()
    conn.close()

# ──────────────────────────────────────────────
# 인증 엔드포인트
# ──────────────────────────────────────────────
class LoginRequest(BaseModel):
    role: str
    user_id: str
    password: str

@app.post("/api/auth/login")
async def login(req: LoginRequest):
    conn = _db()
    user = conn.execute(
        "SELECT * FROM users WHERE user_id=? AND role=? AND password_hash=?",
        (req.user_id, req.role, _hash(req.password))
    ).fetchone()
    conn.close()
    if not user:
        raise HTTPException(401, "아이디 또는 비밀번호가 올바르지 않습니다.")
    user = dict(user)
    token = _make_token(user["user_id"], user["role"])
    return {
        "token": token,
        "user": {"name": user["name"], "dept": user["dept"], "role": user["role"]}
    }

@app.post("/api/auth/logout")
async def logout():
    # JWT는 서버 측 무효화 없음 — 클라이언트에서 토큰 삭제
    return {"ok": True}

# ──────────────────────────────────────────────
# API 설정
# ──────────────────────────────────────────────
class ApiSettings(BaseModel):
    daglo_url: str = ""
    daglo_key: str = ""
    daglo_speakers: int = 4
    claude_key: str = ""
    prompt_custom: str = ""

@app.get("/api/settings")
async def get_settings(user=Depends(require_admin)):
    s = _get_settings()
    if s.get("daglo_key"):
        s["daglo_key"]  = s["daglo_key"][:8]  + "••••••••"
    if s.get("claude_key"):
        s["claude_key"] = s["claude_key"][:10] + "••••••••"
    return s

@app.post("/api/settings")
async def save_settings(settings: ApiSettings, user=Depends(require_admin)):
    existing = _get_settings()
    data = {
        "daglo_url":      settings.daglo_url,
        "daglo_speakers": settings.daglo_speakers,
        "prompt_custom":  settings.prompt_custom,
    }
    if "••••" not in settings.daglo_key:
        data["daglo_key"]  = settings.daglo_key
    if "••••" not in settings.claude_key:
        data["claude_key"] = settings.claude_key
    _save_settings(data)
    return {"ok": True, "message": "설정이 저장되었습니다."}

@app.post("/api/settings/test/{service}")
async def test_connection(service: str, user=Depends(require_admin)):
    cfg = _get_settings()
    if service == "daglo":
        key = cfg.get("daglo_key", "")
        if not key or len(key) < 8:
            return {"ok": False, "message": "API 키가 설정되지 않았습니다."}
        return {"ok": True, "message": "Daglo API 키가 설정되었습니다."}
    elif service == "claude":
        key = cfg.get("claude_key", "")
        if not key or not key.startswith("sk-ant"):
            return {"ok": False, "message": "올바른 Anthropic API 키 형식이 아닙니다."}
        try:
            async with httpx.AsyncClient(timeout=10) as client:
                r = await client.post(
                    "https://api.anthropic.com/v1/messages",
                    headers={
                        "x-api-key": key,
                        "anthropic-version": "2023-06-01",
                        "content-type": "application/json",
                    },
                    json={
                        "model": "claude-haiku-4-5-20251001",
                        "max_tokens": 10,
                        "messages": [{"role": "user", "content": "ping"}],
                    },
                )
            if r.status_code == 200:
                return {"ok": True, "message": "Claude API 연결 성공"}
            return {"ok": False, "message": f"응답 오류: {r.status_code}"}
        except Exception as e:
            return {"ok": False, "message": f"연결 실패: {str(e)}"}
    raise HTTPException(400, "알 수 없는 서비스")

# ──────────────────────────────────────────────
# 브리핑 조회
# ──────────────────────────────────────────────
@app.get("/api/briefing")
async def get_briefing(user=Depends(get_current_user)):
    conn = _db()
    row = conn.execute(
        "SELECT * FROM briefings ORDER BY id DESC LIMIT 1"
    ).fetchone()
    conn.close()
    if not row:
        return {"published": False, "data": None}
    data = dict(row)
    data["analysts"] = json.loads(data["analysts_json"])
    del data["analysts_json"]
    return {"published": True, "data": data}

# ──────────────────────────────────────────────
# 업로드 → Daglo → Claude → 배포
# ──────────────────────────────────────────────
@app.post("/api/process")
async def process(
    meeting_title: str = Form("데일리 브리핑"),
    department:    str = Form("기업분석팀"),
    audio: Optional[UploadFile] = File(None),
    pdf:   Optional[UploadFile] = File(None),
    user=Depends(require_admin),
):
    cfg = _get_settings()
    audio_bytes = await audio.read() if audio else None
    pdf_bytes   = await pdf.read()   if pdf   else None

    if not audio_bytes and not pdf_bytes:
        raise HTTPException(400, "녹음 파일 또는 PDF 중 하나는 필수입니다.")

    # Daglo 전사
    transcript = ""
    if audio_bytes:
        transcript = await call_daglo(
            audio_bytes,
            audio.filename or "recording.mp3",
            cfg.get("daglo_url", ""),
            cfg.get("daglo_key", ""),
            cfg.get("daglo_speakers", 4),
        )
        logger.info(f"[Daglo] 전사 완료: {len(transcript)}자")

    # PDF 추출
    pdf_text = ""
    if pdf_bytes:
        pdf_text = extract_pdf_text(pdf_bytes)
        logger.info(f"[PDF] 추출 완료: {len(pdf_text)}자")

    # Claude 요약
    analysts = await call_claude(
        transcript, pdf_text,
        cfg.get("claude_key", ""),
        cfg.get("prompt_custom", ""),
    )
    logger.info(f"[Claude] 요약 완료: {len(analysts)}명")

    # DB 저장
    conn = _db()
    conn.execute(
        """INSERT INTO briefings
           (meeting_title, department, date, published_at, published_by, analysts_json)
           VALUES (?,?,?,?,?,?)""",
        (
            meeting_title,
            department,
            datetime.now().strftime("%Y년 %m월 %d일"),
            datetime.now().isoformat(),
            user["name"],
            json.dumps(analysts, ensure_ascii=False),
        ),
    )
    conn.commit()
    conn.close()

    return {
        "ok": True,
        "message": f"요약 완료. {len(analysts)}명의 애널리스트 내용이 WM 화면에 배포되었습니다.",
        "analyst_count": len(analysts),
    }

# ──────────────────────────────────────────────
# Daglo API
# ──────────────────────────────────────────────
async def call_daglo(
    audio_bytes: bytes,
    filename: str,
    daglo_url: str,
    daglo_key: str,
    num_speakers: int,
) -> str:
    if not daglo_key:
        logger.warning("[Daglo] API 키 없음 → 더미 스크립트 사용")
        return _dummy_transcript()

    base_url = daglo_url or "https://api.daglo.ai"
    try:
        async with httpx.AsyncClient(timeout=120) as client:
            r = await client.post(
                f"{base_url}/v1/transcriptions",
                headers={"Authorization": f"Bearer {daglo_key}"},
                files={"file": (filename, audio_bytes, "audio/mpeg")},
                data={"language": "ko", "num_speakers": str(num_speakers), "diarization": "true"},
            )
            r.raise_for_status()
            job_id = r.json().get("id") or r.json().get("job_id")

            for _ in range(60):
                await asyncio.sleep(5)
                poll = await client.get(
                    f"{base_url}/v1/transcriptions/{job_id}",
                    headers={"Authorization": f"Bearer {daglo_key}"},
                )
                data = poll.json()
                if data.get("status") == "completed":
                    return _parse_daglo_result(data)
                elif data.get("status") == "failed":
                    raise HTTPException(500, f"Daglo 전사 실패: {data.get('error')}")

            raise HTTPException(504, "Daglo 전사 타임아웃 (5분 초과)")

    except httpx.HTTPStatusError as e:
        logger.error(f"[Daglo] HTTP 오류: {e.response.status_code}")
        raise HTTPException(502, f"Daglo API 오류: {e.response.status_code}")
    except httpx.RequestError as e:
        logger.error(f"[Daglo] 연결 오류: {e}")
        raise HTTPException(502, "Daglo 서버에 연결할 수 없습니다.")

def _parse_daglo_result(data: dict) -> str:
    segments = data.get("segments") or data.get("utterances") or []
    lines = []
    for seg in segments:
        speaker = seg.get("speaker", "Unknown")
        text    = seg.get("text", "").strip()
        if text:
            lines.append(f"[{speaker}] {text}")
    return "\n".join(lines) if lines else data.get("text", "")

def _dummy_transcript() -> str:
    return """[김민준] 안녕하세요. 반도체 섹터 김민준입니다. SK하이닉스 HBM3E 12단 양산이 본격화되면서 엔비디아 GB200 공급 물량이 확대되고 있습니다. 3분기 영업이익은 전분기 대비 18% 증가할 것으로 전망됩니다.

[이소연] 매크로 이소연입니다. 미 연준의 7월 FOMC에서 동결 결정이 나왔습니다. 8월 금융통화위원회에서의 25bp 인하 가능성을 55%로 상향 조정합니다.

[박현우] 중국·소재 담당 박현우입니다. 중국 국무원에서 3차 부동산 부양책을 발표했습니다. POSCO홀딩스와 현대제철은 단기 수혜가 기대됩니다.

[최유진] 헬스케어 최유진입니다. 삼성바이오로직스 5공장 조기 가동이 승인되었고 CDMO 수주 잔고가 역대 최고치를 경신했습니다."""

# ──────────────────────────────────────────────
# PDF 텍스트 추출
# ──────────────────────────────────────────────
def extract_pdf_text(pdf_bytes: bytes) -> str:
    try:
        import fitz
        doc = fitz.open(stream=pdf_bytes, filetype="pdf")
        texts = [page.get_text() for page in doc]
        doc.close()
        return "\n".join(texts)
    except ImportError:
        logger.warning("[PDF] PyMuPDF 없음 → 생략")
        return ""
    except Exception as e:
        logger.error(f"[PDF] 추출 오류: {e}")
        return ""

# ──────────────────────────────────────────────
# Claude API
# ──────────────────────────────────────────────
async def call_claude(
    transcript: str,
    pdf_text: str,
    claude_key: str,
    custom_prompt: str = "",
) -> list:
    if not claude_key:
        logger.warning("[Claude] API 키 없음 → 더미 요약 사용")
        return _dummy_analysts()

    default_prompt = """당신은 증권사 리서치센터 모닝미팅 요약 전문가입니다.
아래 전사 스크립트(및 리포트 발췌)를 분석하여, 애널리스트별로 핵심 내용을 정리해주세요.

규칙:
1. 각 애널리스트의 발언에서 핵심 내용을 정확히 3개의 불렛으로 요약하세요.
2. 각 불렛은 1~2문장으로, 수치·종목명·투자포인트가 포함되도록 작성하세요.
3. 영업 담당자가 고객에게 바로 활용할 수 있는 실용적인 내용으로 작성하세요.
4. 반드시 아래 JSON 형식으로만 응답하세요.

응답 형식:
[
  {
    "name": "홍길동 애널리스트",
    "dept": "담당 섹터",
    "bullets": ["불렛1", "불렛2", "불렛3"],
    "topics": ["토픽1", "토픽2"]
  }
]"""

    system_prompt = custom_prompt.strip() if custom_prompt.strip() else default_prompt

    content_parts = []
    if transcript:
        content_parts.append(f"=== 전사 스크립트 ===\n{transcript}")
    if pdf_text:
        content_parts.append(f"=== 리포트 발췌 ===\n{pdf_text[:8000]}")

    try:
        async with httpx.AsyncClient(timeout=60) as client:
            r = await client.post(
                "https://api.anthropic.com/v1/messages",
                headers={
                    "x-api-key": claude_key,
                    "anthropic-version": "2023-06-01",
                    "content-type": "application/json",
                },
                json={
                    "model": "claude-sonnet-4-6",
                    "max_tokens": 4096,
                    "system": system_prompt,
                    "messages": [{"role": "user", "content": "\n\n".join(content_parts)}],
                },
            )
            r.raise_for_status()
            raw = r.json()["content"][0]["text"].strip()

            if raw.startswith("```"):
                raw = raw.split("```")[1]
                if raw.startswith("json"):
                    raw = raw[4:]

            return json.loads(raw)

    except json.JSONDecodeError as e:
        logger.error(f"[Claude] JSON 파싱 실패: {e}")
        raise HTTPException(500, "Claude 응답 파싱 오류. 프롬프트를 조정해보세요.")
    except httpx.HTTPStatusError as e:
        logger.error(f"[Claude] HTTP 오류: {e.response.status_code}")
        raise HTTPException(502, f"Claude API 오류: {e.response.status_code}")
    except httpx.RequestError as e:
        logger.error(f"[Claude] 연결 오류: {e}")
        raise HTTPException(502, "Claude 서버에 연결할 수 없습니다.")

def _dummy_analysts() -> list:
    return [
        {
            "name": "김민준 애널리스트", "dept": "반도체·IT",
            "bullets": [
                "SK하이닉스 HBM3E 12단 양산 본격화 — 엔비디아 GB200 공급 물량 확대, 3Q 영업이익 QoQ +18% 전망",
                "DRAM 스팟 가격 5주 연속 상승, PC·모바일 재고 조정 마무리 국면 진입",
                "삼성전자 파운드리 2nm 수율 개선 확인 — 퀄컴·엔비디아 테스트칩 수주 가능성 재부각",
            ],
            "topics": ["반도체", "HBM", "파운드리"],
        },
        {
            "name": "이소연 애널리스트", "dept": "매크로·채권",
            "bullets": [
                "미 연준 7월 FOMC 동결 — 파월 '인플레 경로 확신 필요', 연내 1회 인하 기본 시나리오 유지",
                "국내 6월 CPI 전월비 +0.2%, 근원물가 안정 → 8월 금통위 25bp 인하 가능성 55%로 상향",
                "달러인덱스 102 하회 시 원화 강세 압력, 수출주 실적 민감도 체크 필요",
            ],
            "topics": ["Fed", "금리", "환율"],
        },
        {
            "name": "박현우 애널리스트", "dept": "중국·소재",
            "bullets": [
                "중국 국무원 3차 부동산 부양책 — 주담대 금리 추가 인하·미분양 재고 정부매입 규모 확대",
                "POSCO홀딩스·현대제철 단기 수혜, 중국발 철강 수요 바닥 확인 시그널",
                "리튬 가격 반등 조짐, LG화학·에코프로 소재 마진 개선 2H 집중 예상",
            ],
            "topics": ["중국", "소재", "철강"],
        },
        {
            "name": "최유진 애널리스트", "dept": "헬스케어",
            "bullets": [
                "삼성바이오 5공장 조기 가동 승인, CDMO 수주 잔고 역대 최고 — 연간 가이던스 상향 여지",
                "셀트리온 짐펜트라 미국 처방 6월 전월대비 +31%, 피크세일즈 2026년으로 앞당겨",
                "하반기 ASCO 후속 발표 집중 — 유한양행·한미약품 파이프라인 모멘텀 점검 권고",
            ],
            "topics": ["바이오", "CDMO", "신약"],
        },
    ]

# ──────────────────────────────────────────────
# 프론트엔드 서빙
# ──────────────────────────────────────────────
frontend_dir = Path(__file__).parent
if frontend_dir.exists():
    app.mount("/", StaticFiles(directory=str(frontend_dir), html=True), name="frontend")

if __name__ == "__main__":
    port = int(os.getenv("PORT", 8000))
    uvicorn.run("main:app", host="0.0.0.0", port=port, reload=True)
