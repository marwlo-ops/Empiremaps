import asyncio
import base64
import hashlib
import hmac
import json
import logging
import os
import re
import time
from datetime import UTC, datetime, timedelta
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import quote

import httpx
from fastapi import Depends, FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import DateTime, Float, Integer, String, Text, case, create_engine, func, select, text
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, sessionmaker

ROOT = Path(__file__).resolve().parent.parent
SITE = ROOT / "site"
DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./empiremaps.db")
if DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = DATABASE_URL.replace("postgres://", "postgresql+psycopg://", 1)
elif DATABASE_URL.startswith("postgresql://") and "+psycopg" not in DATABASE_URL:
    DATABASE_URL = DATABASE_URL.replace("postgresql://", "postgresql+psycopg://", 1)
connect_args = {"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {}
engine = create_engine(DATABASE_URL, pool_pre_ping=True, connect_args=connect_args)
# SQLite has no schemas; PostgreSQL uses an isolated Empiremaps schema.
# All ORM models below select schema=None for SQLite and schema="empiremaps"
# for PostgreSQL, so the same session factory works with either backend.
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)

if engine.dialect.name == "postgresql":
    with engine.begin() as connection:
        connection.execute(text('CREATE SCHEMA IF NOT EXISTS empiremaps'))

class Base(DeclarativeBase):
    pass

class User(Base):
    __tablename__ = "web_users"
    __table_args__ = {"schema": None} if engine.dialect.name == "sqlite" else {"schema": "empiremaps"}
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    email: Mapped[str] = mapped_column(String(320), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(256))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(UTC))

class BotPlayerIndex(Base):
    __tablename__ = "bot_player_index"
    __table_args__ = {"schema": None} if DATABASE_URL.startswith("sqlite") else {"schema": "empiremaps"}
    server: Mapped[str] = mapped_column(String(40), primary_key=True)
    payload: Mapped[str] = mapped_column(Text)
    loaded_at: Mapped[float] = mapped_column(Float)

class HonorSnapshot(Base):
    __tablename__ = "honor_snapshots"
    __table_args__ = {"schema": None} if DATABASE_URL.startswith("sqlite") else {"schema": "empiremaps"}
    server: Mapped[str] = mapped_column(String(40), primary_key=True)
    player_key: Mapped[str] = mapped_column(String(100), primary_key=True)
    player_name: Mapped[str] = mapped_column(String(100))
    alliance: Mapped[str] = mapped_column(String(120), default="")
    honor: Mapped[int] = mapped_column(Integer)
    observed_at: Mapped[float] = mapped_column(Float)

class HonorChangeEvent(Base):
    __tablename__ = "honor_change_events"
    __table_args__ = {"schema": None} if DATABASE_URL.startswith("sqlite") else {"schema": "empiremaps"}
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    server: Mapped[str] = mapped_column(String(40), index=True)
    player_key: Mapped[str] = mapped_column(String(100), index=True)
    player_name: Mapped[str] = mapped_column(String(100))
    alliance: Mapped[str] = mapped_column(String(120), default="")
    delta: Mapped[int] = mapped_column(Integer)
    before_honor: Mapped[int] = mapped_column(Integer)
    after_honor: Mapped[int] = mapped_column(Integer)
    observed_at: Mapped[float] = mapped_column(Float)
    pair_key: Mapped[str] = mapped_column(String(100), default="")

class PushSubscription(Base):
    __tablename__ = "push_subscriptions"
    __table_args__ = {"schema": None} if DATABASE_URL.startswith("sqlite") else {"schema": "empiremaps"}
    endpoint: Mapped[str] = mapped_column(Text, primary_key=True)
    subscription_json: Mapped[str] = mapped_column(Text)
    targets_json: Mapped[str] = mapped_column(Text, default="[]")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(UTC))

Base.metadata.create_all(engine)

app = FastAPI(title="Empiremaps API", version="0.1.0", docs_url="/api/docs", redoc_url=None)
# Read-only public tracker endpoints are consumed by the separate Empirenew static frontend.
# No cookies or credentials are exposed through this CORS policy.
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["GET", "OPTIONS"], allow_headers=["Accept", "Content-Type"])
SECRET = os.getenv("JWT_SECRET_KEY", "")
if not SECRET:
    SECRET = "local-development-only-change-before-deploy"

class Credentials(BaseModel):
    email: EmailStr
    password: str = Field(min_length=10, max_length=128)

class GameQuery(BaseModel):
    server: str = Field(default="PL1", min_length=2, max_length=24)

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

def password_hash(password: str, salt: bytes | None = None) -> str:
    salt = salt or os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 310_000)
    return base64.urlsafe_b64encode(salt).decode().rstrip("=") + "." + base64.urlsafe_b64encode(digest).decode().rstrip("=")

def verify_password(password: str, encoded: str) -> bool:
    try:
        salt_s, digest_s = encoded.split(".", 1)
        salt = base64.urlsafe_b64decode(salt_s + "=" * (-len(salt_s) % 4))
        expected = base64.urlsafe_b64decode(digest_s + "=" * (-len(digest_s) % 4))
        actual = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 310_000)
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False

def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")

def make_token(user: User) -> str:
    header = b64(json.dumps({"alg":"HS256","typ":"JWT"}).encode())
    payload = b64(json.dumps({"sub":str(user.id),"email":user.email,"exp":int(time.time())+60*60*24*7}).encode())
    body = f"{header}.{payload}"
    sig = b64(hmac.new(SECRET.encode(), body.encode(), hashlib.sha256).digest())
    return f"{body}.{sig}"

def current_user() -> User:
    """Publiczny tryb Empiremaps: panel nie wymaga konta ani tokenu."""
    return User(id=0, email="Tryb publiczny", password_hash="")

@app.get("/api/health")
def health():
    return {"ok": True, "service": "Empiremaps Web API", "version": "0.1.0", "time": datetime.now(UTC).isoformat()}

@app.post("/api/auth/register")
def register(body: Credentials, db: Session = Depends(get_db)):
    email = str(body.email).lower().strip()
    if db.scalar(select(User).where(User.email == email)):
        raise HTTPException(409, "Konto z tym adresem e-mail już istnieje.")
    user = User(email=email, password_hash=password_hash(body.password))
    db.add(user)
    db.commit()
    db.refresh(user)
    return {"token": make_token(user), "user": {"id": user.id, "email": user.email}}

@app.post("/api/auth/login")
def login(body: Credentials, db: Session = Depends(get_db)):
    email = str(body.email).lower().strip()
    user = db.scalar(select(User).where(User.email == email))
    if not user or not verify_password(body.password, user.password_hash):
        raise HTTPException(401, "Nieprawidłowy e-mail lub hasło.")
    return {"token": make_token(user), "user": {"id": user.id, "email": user.email}}

@app.get("/api/auth/me")
def me(user: User = Depends(current_user)):
    return {"id": user.id, "email": user.email, "created_at": user.created_at.isoformat()}

SERVERS = ["PL1","PL2","INT1","DE1","FR1","E4K_PL1","E4K_PL1_BETA","E4K_FR1","E4K_DE1","E4K_INT1"]
def game_headers(server: str):
    if not re.fullmatch(r"[A-Za-z0-9_-]{2,40}", server):
        raise HTTPException(400, "Nieprawidłowy identyfikator serwera.")
    headers = {"Accept":"application/json","gge-server":server.upper(),"User-Agent":"Empiremaps-Web/0.1"}
    key = os.getenv("GGETRACKER_API_KEY")
    if key:
        headers["X-Api-Key"] = key
    return headers

async def tracker_get(path: str, server: str):
    url = "https://api.gge-tracker.com/api/v1/" + path.lstrip("/")
    try:
        async with httpx.AsyncClient(timeout=15, follow_redirects=True) as client:
            response = await client.get(url, headers=game_headers(server))
        if response.status_code == 404:
            raise HTTPException(404, "Nie znaleziono danych. Sprawdź nazwę i serwer.")
        if response.status_code == 429:
            raise HTTPException(429, "Limit zapytań do GGE Tracker. Spróbuj za chwilę.")
        if response.status_code >= 400:
            raise HTTPException(502, f"GGE Tracker zwrócił błąd {response.status_code}.")
        return response.json()
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(502, "Nie udało się połączyć z GGE Tracker.")

@app.get("/api/game/servers")
def servers(user: User = Depends(current_user)):
    return {"servers": SERVERS}

@app.get("/api/game/player/{name}")
async def player(name: str, server: str = "PL1", user: User = Depends(current_user)):
    if len(name) > 80 or not name.strip():
        raise HTTPException(400, "Podaj prawidłową nazwę gracza.")
    data = await tracker_get("players/" + quote(name.strip(), safe=""), server)
    if isinstance(data, list):
        data = data[0] if data else {}
    return {"data": data, "server": server.upper()}

@app.get("/api/game/alliance/{name}")
async def alliance(name: str, server: str = "PL1", user: User = Depends(current_user)):
    if len(name) > 100 or not name.strip():
        raise HTTPException(400, "Podaj prawidłową nazwę sojuszu.")
    data = await tracker_get("alliances/name/" + quote(name.strip(), safe=""), server)
    if isinstance(data, list):
        data = data[0] if data else {}
    return {"data": data, "server": server.upper()}

@app.get("/api/game/player/{name}/fortress-history")
async def fortress_history(name: str, server: str = "PL1", user: User = Depends(current_user)):
    profile = await tracker_get("players/" + quote(name.strip(), safe=""), server)
    if isinstance(profile, list):
        profile = profile[0] if profile else {}
    player_id = profile.get("player_id") or profile.get("id")
    if not player_id:
        raise HTTPException(404, "Nie znaleziono gracza w tym serwerze.")
    history = await tracker_get(f"dungeons/player/{player_id}?lastDays=365", server)
    return {"player": profile, "dungeons": history.get("dungeons", []), "server": server.upper()}

@app.get("/api/game/server/statistics")
async def server_statistics(server: str = "PL1", user: User = Depends(current_user)):
    return {"data": await tracker_get("server/statistics", server), "server": server.upper()}



# Discord-bot feature port: HTTP services for the Empiremaps web interface.
BOT_API_BASE = "https://api.gge-tracker.com/api/v1"

def bot_headers(server: str):
    if not re.fullmatch(r"[A-Za-z0-9_-]{2,40}", server):
        raise HTTPException(400, "Nieprawidłowy identyfikator serwera.")
    headers = {
        "Accept": "application/json",
        "gge-server": server.upper(),
        "User-Agent": "Mozilla/5.0 Empiremaps-Web/1.0 (GGE Assistant web port)",
    }
    key = os.getenv("GGETRACKER_API_KEY")
    if key:
        headers["X-Api-Key"] = key
    return headers

async def bot_tracker_get(path: str, server: str, params: dict | None = None):
    url = BOT_API_BASE + "/" + path.lstrip("/")
    safe_params = dict(params or {})
    try:
        async with httpx.AsyncClient(timeout=45, follow_redirects=True) as client:
            response = await client.get(url, headers=bot_headers(server), params=safe_params)
        logging.info("GGE Tracker request path=%s server=%s params=%s status=%s bytes=%s",
                     path, server.upper(), safe_params, response.status_code, len(response.content))
        if response.status_code == 404:
            raise HTTPException(404, "Brak danych dla wybranego serwera lub obiektu.")
        if response.status_code == 429:
            raise HTTPException(429, "API GGE Tracker ograniczyło liczbę zapytań. Spróbuj ponownie za chwilę.")
        if response.status_code >= 400:
            detail = response.text[:300].replace("\\n", " ")
            logging.error("GGE Tracker error path=%s server=%s status=%s body=%s", path, server.upper(), response.status_code, detail)
            raise HTTPException(502, f"GGE Tracker zwrócił błąd {response.status_code}: {detail}")
        try:
            return response.json()
        except ValueError as exc:
            logging.error("GGE Tracker returned invalid JSON path=%s server=%s body=%s", path, server.upper(), response.text[:300])
            raise HTTPException(502, "GGE Tracker zwrócił nieprawidłowe dane JSON.") from exc
    except HTTPException:
        raise
    except Exception as exc:
        logging.exception("GGE Tracker connection failure path=%s server=%s: %s", path, server.upper(), exc)
        raise HTTPException(502, "Nie udało się połączyć z API GGE Tracker.")
    

BOT_SUGGEST_CACHE: dict[str, dict] = {}
BOT_SCAN_STATUS: dict[str, dict] = {}
BOT_SCAN_TASKS: dict[str, asyncio.Task] = {}
BOT_DOVE_CACHE: dict[str, dict] = {}
BOT_DOVE_STATUS: dict[str, dict] = {}

def load_persisted_bot_index(server: str):
    key = server.upper()
    try:
        with SessionLocal() as db:
            row = db.get(BotPlayerIndex, key)
            if not row:
                return None
            payload = json.loads(row.payload)
            if not isinstance(payload, dict) or not isinstance(payload.get("players"), list) or not isinstance(payload.get("alliances"), list):
                return None
            payload["loaded"] = float(row.loaded_at)
            return payload
    except Exception:
        logging.exception("Nie udało się odczytać trwałego indeksu graczy %s", key)
        return None

def save_persisted_bot_index(server: str, payload: dict):
    key = server.upper()
    try:
        with SessionLocal() as db:
            row = db.get(BotPlayerIndex, key)
            serialized = json.dumps({k: v for k, v in payload.items() if k != "loaded"}, ensure_ascii=False)
            if row:
                row.payload = serialized
                row.loaded_at = float(payload["loaded"])
            else:
                db.add(BotPlayerIndex(server=key, payload=serialized, loaded_at=float(payload["loaded"])))
            db.commit()
    except Exception:
        logging.exception("Nie udało się zapisać trwałego indeksu graczy %s", key)


async def _scan_server_for_suggestions(server: str):
    """Pobiera indeks nazw graczy/sojuszy z paginowanego API; bez zależności od Discorda."""
    key = server.upper()
    status = BOT_SCAN_STATUS.setdefault(key, {})
    status.update({"running": True, "started_at": datetime.now(UTC).isoformat(), "error": None, "pages_completed": 0, "total_pages": None, "players_found": 0, "alliances_found": 0})
    try:
        # Mirror the proven player-scan query used by the source bot.
        # Tracker returns pagination.total_pages; request the same 100 rows/page.
        scan_params = {
            "limit": 100, "page": 1, "banFilter": 0,
            "allianceFilter": -1, "protectionFilter": -1,
            "inactiveFilter": 1, "kingdomFilter": 999,
            "orderBy": "might_current", "orderType": "DESC",
        }
        first = await bot_tracker_get("players", key, scan_params)
        def unpack(payload):
            if isinstance(payload, list):
                return payload, {}
            if not isinstance(payload, dict):
                return [], {}
            items = payload.get("players", payload.get("items", payload.get("data", [])))
            if isinstance(items, dict):
                items = items.get("players", items.get("items", items.get("data", [])))
            meta = payload.get("pagination", payload)
            return (items if isinstance(items, list) else []), (meta if isinstance(meta, dict) else {})
        rows, meta = unpack(first)
        if not rows:
            raise RuntimeError("API nie zwróciło listy graczy.")
        total_pages_value = meta.get("total_pages", meta.get("totalPages", meta.get("last_page")))
        if total_pages_value is None:
            total_count = meta.get("total_items_count", meta.get("total", meta.get("totalItemsCount")))
            if isinstance(total_count, (int, float)):
                total_pages_value = max(1, (int(total_count) + 99) // 100)
        total_pages = max(1, min(int(total_pages_value or 1), 200))
        players = {}
        def add_rows(items):
            for item in items:
                if not isinstance(item, dict):
                    continue
                name = item.get("player_name") or item.get("name")
                if not name:
                    continue
                alliance = item.get("alliance_name") or item.get("alliance") or ""
                if isinstance(alliance, dict):
                    alliance = alliance.get("name", "")
                if isinstance(alliance, str) and alliance.startswith("[") and alliance.endswith("]"):
                    alliance = alliance[1:-1]
                players[str(name).strip()] = str(alliance).strip()
        add_rows(rows)
        status.update({"pages_completed": 1, "total_pages": total_pages, "players_found": len(players)})
        # Fetch the server index in parallel batches instead of one page every
        # 1.2 seconds. This is the progress shown above the Dove selector and
        # was the main reason the page sat at e.g. 65/200 for minutes.
        semaphore = asyncio.Semaphore(8)
        completed = 1
        async def fetch_index_page(page):
            async with semaphore:
                page_params = dict(scan_params)
                page_params["page"] = page
                last_error = None
                for attempt in range(3):
                    try:
                        payload = await bot_tracker_get("players", key, page_params)
                        page_rows, _ = unpack(payload)
                        if not page_rows:
                            raise RuntimeError(f"Pusta strona indeksu graczy: {page}/{total_pages}")
                        return page, page_rows
                    except HTTPException as exc:
                        last_error = exc
                        if exc.status_code != 429 or attempt == 2:
                            raise
                        await asyncio.sleep(2 * (attempt + 1))
                raise RuntimeError(f"Nie udało się pobrać strony {page}: {last_error}")
        page_numbers = list(range(2, total_pages + 1))
        for offset in range(0, len(page_numbers), 16):
            batch = page_numbers[offset:offset + 16]
            results = await asyncio.gather(*(fetch_index_page(page) for page in batch))
            for page, page_rows in sorted(results, key=lambda item: item[0]):
                add_rows(page_rows)
                completed += 1
            alliances_progress = {v for v in players.values() if v and v.casefold() != "sans alliance"}
            status.update({"pages_completed": completed, "total_pages": total_pages,
                           "players_found": len(players), "alliances_found": len(alliances_progress)})
        alliances = sorted({v for v in players.values() if v and v.casefold() != "sans alliance"}, key=str.casefold)
        BOT_SUGGEST_CACHE[key] = {
            "loaded": time.time(), "players": sorted(players.keys(), key=str.casefold),
            "player_alliances": players,
            "alliances": alliances, "scan_available": bool(players),
            "player_count": len(players), "page_count": total_pages,
        }
        save_persisted_bot_index(key, BOT_SUGGEST_CACHE[key])
        status.update({"running": False, "finished_at": datetime.now(UTC).isoformat(),
                       "players": len(players), "alliances": len(alliances), "pages": total_pages,
                       "pages_completed": total_pages, "total_pages": total_pages,
                       "players_found": len(players), "alliances_found": len(alliances), "error": None})
    except Exception as exc:
        status.update({"running": False, "finished_at": datetime.now(UTC).isoformat(),
                       "error": str(exc)[:300], "players_found": status.get("players_found", 0)})
    finally:
        BOT_SCAN_TASKS.pop(key, None)

@app.get("/api/bot/scan/status")
def bot_scan_status(server: str = "E4K_PL1_BETA", user: User = Depends(current_user)):
    key = server.upper()
    cached = BOT_SUGGEST_CACHE.get(key)
    if not cached:
        cached = load_persisted_bot_index(key) or {}
        if cached:
            BOT_SUGGEST_CACHE[key] = cached
    return {"server": key, "scan": BOT_SCAN_STATUS.get(key, {"running": False}),
            "cached": bool(cached.get("scan_available")), "cached_at": cached.get("loaded"),
            "players": cached.get("player_count", 0), "alliances": len(cached.get("alliances", []))}

@app.post("/api/bot/scan/{server}")
async def bot_scan_start(server: str, user: User = Depends(current_user)):
    if not re.fullmatch(r"[A-Za-z0-9_-]{2,40}", server):
        raise HTTPException(400, "Nieprawidłowy serwer.")
    key = server.upper()
    if key not in BOT_SCAN_TASKS:
        BOT_SCAN_TASKS[key] = asyncio.create_task(_scan_server_for_suggestions(key))
    return {"server": key, "running": True, "message": "Skan graczy i sojuszy został uruchomiony w tle."}

@app.get("/api/bot/suggestions")
async def bot_suggestions(
    q: str = "",
    kind: str = "players",
    server: str = "E4K_PL1_BETA",
    user: User = Depends(current_user),
):
    if kind not in ("players", "alliances"):
        raise HTTPException(400, "Nieprawidłowy typ podpowiedzi.")
    if len(q) > 80:
        raise HTTPException(400, "Fraza jest zbyt długa.")
    if not re.fullmatch(r"[A-Za-z0-9_-]{2,40}", server):
        raise HTTPException(400, "Nieprawidłowy serwer.")
    key = server.upper()
    cache = BOT_SUGGEST_CACHE.get(key)
    if not cache:
        cache = load_persisted_bot_index(key)
        if cache:
            BOT_SUGGEST_CACHE[key] = cache
    if not cache or time.time() - cache["loaded"] > 21600:
        if key not in BOT_SCAN_TASKS:
            BOT_SCAN_TASKS[key] = asyncio.create_task(_scan_server_for_suggestions(key))
        return {"items": [], "kind": kind, "server": key, "source": "live_player_scan",
                "scan_available": False, "scan_running": True,
                "message": "Trwa pobieranie listy graczy i sojuszy z serwera. Podpowiedzi pojawią się po zakończeniu skanu."}
    needle = q.casefold().strip()
    values = cache[kind]
    if needle:
        values = [name for name in values if needle in name.casefold()]
        values.sort(key=lambda name: (not name.casefold().startswith(needle), name.casefold()))
    else:
        values = values[:25]
    return {"items": values[:25], "kind": kind, "server": key, "source": "live_player_scan",
            "scan_available": True, "scan_running": False, "message": None,
            "cached_at": cache["loaded"]}

@app.get("/api/bot/doves/alliances")
async def bot_dove_alliances(server: str = "E4K_PL1_BETA", user: User = Depends(current_user)):
    if not re.fullmatch(r"[A-Za-z0-9_-]{2,40}", server):
        raise HTTPException(400, "Nieprawidłowy serwer.")
    key = server.upper()
    cache = BOT_SUGGEST_CACHE.get(key) or load_persisted_bot_index(key)
    if cache:
        BOT_SUGGEST_CACHE[key] = cache
        items = cache.get("alliances", [])
        if items:
            return {"server": key, "items": items, "count": len(items), "ready": True}
    dove_cache = BOT_DOVE_CACHE.get(key)
    if dove_cache and dove_cache.get("alliances"):
        items = dove_cache["alliances"]
        return {"server": key, "items": items, "count": len(items), "ready": True, "source": "dove_cache"}
    if key not in BOT_SCAN_TASKS:
        BOT_SCAN_TASKS[key] = asyncio.create_task(_scan_server_for_suggestions(key))
    return {"server": key, "items": [], "count": 0, "ready": False,
            "scan_running": key in BOT_SCAN_TASKS,
            "message": "Lista sojuszy jest budowana z indeksu serwera."}

async def _load_bot_doves(server: str, page_limit: int, alliance: str, player: str):
    """Pobiera wszystkie rekordy graczy z GGE Tracker i lokalnie filtruje aktywne Dove."""
    key = server.upper()
    page_limit = max(1, min(int(page_limit), 200))
    params = {"limit": 100, "page": 1, "banFilter": 0, "allianceFilter": -1,
        "protectionFilter": -1, "inactiveFilter": -1, "kingdomFilter": 999,
        "orderBy": "might_current", "orderType": "DESC"}
    def unpack(payload):
        if isinstance(payload, list):
            return payload, {}
        if not isinstance(payload, dict):
            return [], {}
        rows = payload.get("players", payload.get("items", payload.get("data", [])))
        if isinstance(rows, dict):
            rows = rows.get("players", rows.get("items", rows.get("data", [])))
        meta = payload.get("pagination", payload)
        return (rows if isinstance(rows, list) else []), (meta if isinstance(meta, dict) else {})
    status = BOT_DOVE_STATUS.setdefault(key, {})
    status.update({"running": True, "pages_completed": 0, "total_pages": None, "players_scanned": 0, "error": None})
    try:
        async def fetch_page(page):
            query = dict(params); query["page"] = page
            for attempt, delay in enumerate((0, 5, 12, 25)):
                if delay:
                    await asyncio.sleep(delay)
                try:
                    return await bot_tracker_get("players", key, query)
                except HTTPException as exc:
                    if exc.status_code != 429 or attempt == 3:
                        raise
            raise RuntimeError("GGE Tracker nie zwrócił strony graczy.")
        first = await fetch_page(1)
        rows, meta = unpack(first)
        if not rows:
            raise RuntimeError(f"GGE Tracker nie zwrócił graczy. Odpowiedź: {str(first)[:250]}")
        total_value = meta.get("total_pages", meta.get("totalPages", meta.get("last_page")))
        if total_value is None:
            count = meta.get("total_items_count", meta.get("total", meta.get("totalItemsCount")))
            total_value = max(1, (int(count) + 99) // 100) if count is not None else 1
        total_pages = max(1, min(int(total_value or 1), page_limit))
        all_rows = list(rows)
        status.update({"pages_completed": 1, "total_pages": total_pages, "players_scanned": len(all_rows)})
        page_numbers = list(range(2, total_pages + 1))
        semaphore = asyncio.Semaphore(8)
        async def fetch_and_unpack(page):
            async with semaphore:
                payload = await fetch_page(page)
                page_rows, page_meta = unpack(payload)
                return page, page_rows, page_meta
        # Fetch the paginated roster concurrently; the old sequential loop
        # could take many minutes and the UI timed out before results appeared.
        for offset in range(0, len(page_numbers), 18):
            batch = page_numbers[offset:offset + 18]
            results = await asyncio.gather(*(fetch_and_unpack(page) for page in batch))
            for page, page_rows, _ in sorted(results, key=lambda x: x[0]):
                if not page_rows:
                    raise RuntimeError(f"GGE Tracker returned an empty player page {page}/{total_pages}")
                all_rows.extend(page_rows)
                status.update({"pages_completed": page, "total_pages": total_pages,
                               "players_scanned": len(all_rows)})
        now = datetime.now(UTC)
        items, alliances = [], set()
        date_fields = ("peace_disabled_at", "peaceDisabledAt", "protection_until", "protectionUntil",
                       "protection_end", "protectionEnd", "dove_until", "doveUntil")
        keys_seen = sorted({str(k) for row in all_rows[:25] if isinstance(row, dict) for k in row.keys()})
        found_date_field = 0
        for row in all_rows:
            if not isinstance(row, dict):
                continue
            alliance_name = row.get("alliance_name") or row.get("alliance") or "Bez sojuszu"
            if isinstance(alliance_name, dict):
                alliance_name = alliance_name.get("name") or "Bez sojuszu"
            alliance_name = str(alliance_name).strip() or "Bez sojuszu"
            if alliance_name.casefold() not in ("bez sojuszu", "sans alliance"):
                alliances.add(alliance_name)
            until = next((row.get(field) for field in date_fields if row.get(field) not in (None, "", "null")), None)
            if until is None:
                continue
            found_date_field += 1
            try:
                end = datetime.fromisoformat(str(until).replace("Z", "+00:00"))
                if end.tzinfo is None:
                    end = end.replace(tzinfo=UTC)
                end = end.astimezone(UTC)
            except (TypeError, ValueError):
                continue
            if end <= now:
                continue
            items.append({"player": row.get("player_name") or row.get("name") or "—",
                "alliance": alliance_name, "player_id": row.get("player_id") or row.get("id"),
                "peace_disabled_at": end.isoformat(), "updated_at": row.get("updated_at"),
                "might": row.get("might_current")})
        all_alliances = sorted(alliances, key=str.casefold)
        if alliance.strip():
            items = [x for x in items if x["alliance"].casefold() == alliance.strip().casefold()]
        if player.strip():
            items = [x for x in items if player.strip().casefold() in x["player"].casefold()]
        items.sort(key=lambda x: x["peace_disabled_at"])
        generated = now.isoformat()
        warning = None if found_date_field else "GGE Tracker zwrócił graczy, ale nie przekazał pola końca ochrony Dove (peace_disabled_at)."
        BOT_DOVE_CACHE[key] = {"loaded": time.time(), "items": items, "alliances": all_alliances,
            "scanned_players": len(all_rows), "generated_at": generated, "warning": warning}
        BOT_DOVE_STATUS[key] = {"running": False, "pages_completed": total_pages, "total_pages": total_pages,
            "players_scanned": len(all_rows), "protection_records": found_date_field, "error": None,
            "warning": warning, "sample_fields": keys_seen, "finished_at": generated}
        return {"server": key, "items": items, "count": len(items), "alliances": all_alliances,
            "pages_scanned": total_pages, "scanned_players": len(all_rows), "cached": False,
            "warning": warning, "generated_at": generated}
    except Exception as exc:
        BOT_DOVE_STATUS[key] = {"running": False, "error": str(exc)[:400],
            "finished_at": datetime.now(UTC).isoformat()}
        logging.exception("GGE Tracker Dove scan failed for %s", key)
        raise HTTPException(502, f"Nie udało się pobrać ochron Dove: {str(exc)[:250]}") from exc


BOT_DOVE_TASKS: dict[str, asyncio.Task] = {}

@app.get("/api/bot/doves")
async def bot_doves(server: str = "E4K_PL1_BETA", page_limit: int = 200, alliance: str = "", player: str = "", user: User = Depends(current_user)):
    if not re.fullmatch(r"[A-Za-z0-9_-]{2,40}", server):
        raise HTTPException(400, "Nieprawidłowy serwer.")
    key = server.upper()
    cached = BOT_DOVE_CACHE.get(key)
    if cached and time.time() - cached.get("loaded", 0) < 300:
        items = [x for x in cached["items"] if (not alliance.strip() or x["alliance"].casefold() == alliance.strip().casefold()) and (not player.strip() or player.strip().casefold() in x["player"].casefold())]
        items.sort(key=lambda x: x["peace_disabled_at"])
        return {"server": key, "items": items, "count": len(items), "alliances": cached["alliances"], "scanned_players": cached["scanned_players"], "cached": True, "ready": True, "warning": cached.get("warning"), "generated_at": cached["generated_at"]}
    task = BOT_DOVE_TASKS.get(key)
    status = BOT_DOVE_STATUS.get(key, {})
    if task is None and status.get("error"):
        return {"server": key, "items": [], "count": 0, "ready": False, "running": False,
                "error": status["error"], "status": status}
    if task is None or task.done():
        async def run_scan():
            try:
                await _load_bot_doves(key, page_limit, alliance, player)
            except Exception as exc:
                BOT_DOVE_STATUS[key] = {"running": False, "error": str(exc)[:300],
                                        "finished_at": datetime.now(UTC).isoformat()}
            finally:
                BOT_DOVE_TASKS.pop(key, None)
        BOT_DOVE_STATUS[key] = {"running": True, "pages_completed": 0, "total_pages": None,
                                "players_scanned": 0, "error": None}
        BOT_DOVE_TASKS[key] = asyncio.create_task(run_scan())
    return {"server": key, "items": [], "count": 0, "ready": False, "running": True,
            "status": BOT_DOVE_STATUS.get(key, {}), "message": "Skan ochron Dove trwa w tle."}


@app.get("/api/bot/fortresses/meta")
async def bot_fortress_meta(server: str = "E4K_PL1_BETA", user: User = Depends(current_user)):
    return {"data": await bot_tracker_get("dungeons/meta", server), "server": server.upper()}

@app.get("/api/bot/fortresses")
async def bot_fortresses(
    server: str = "E4K_PL1_BETA",
    player: str = "",
    kingdom_ids: str = "",
    page: int = 1,
    size: int = 100,
    user: User = Depends(current_user),
):
    if page < 1 or size < 1 or size > 500:
        raise HTTPException(400, "Nieprawidłowy zakres strony lub liczby wyników.")
    params = {"page": page, "size": size}
    if player.strip():
        params["filterByPlayerName"] = player.strip()[:80]
        params["nearPlayerName"] = player.strip()[:80]
    if kingdom_ids.strip():
        selected_kids = [part.strip() for part in kingdom_ids.split(",") if part.strip().isdigit()]
        if selected_kids:
            params["filterByKid"] = "[" + ",".join(f'"{kid}"' for kid in selected_kids) + "]"
    return {"data": await bot_tracker_get("dungeons", server, params), "server": server.upper()}

@app.get("/api/bot/storms/meta")
async def bot_storm_meta(server: str = "E4K_PL1_BETA", user: User = Depends(current_user)):
    return {"data": await bot_tracker_get("storms/meta", server), "server": server.upper()}

@app.get("/api/bot/storms/forts")
async def bot_storm_forts(
    server: str = "E4K_PL1_BETA",
    page: int = 1,
    size: int = 500,
    availability: int = 1,
    levels: str = "",
    min_attacks: int = 0,
    user: User = Depends(current_user),
):
    if page < 1 or size < 1 or size > 500 or availability not in (0, 1, 2, 3) or not 0 <= min_attacks <= 10:
        raise HTTPException(400, "Nieprawidłowe filtry fortów sztormowych.")
    level_map = {"40":[10], "50":[11], "60":[7,12], "70":[8,13], "80":[9,14]}
    selected = [item.strip() for item in levels.split(",") if item.strip()]
    if any(item not in level_map for item in selected):
        raise HTTPException(400, "Nieprawidłowy poziom fortu.")
    isle_ids = [i for level in selected for i in level_map[level]] if selected else [7,8,9,10,11,12,13,14]
    params = {
        "page": page, "size": size, "minAttacksLeft": min_attacks,
        "filterByIsleIds": "[" + ",".join(map(str, isle_ids)) + "]",
        "orderDirection": "desc",
    }
    if availability:
        params["filterByAvailability"] = availability

    # Pobierz wszystkie strony wyników, tak jak robi to bot Discord.
    first_payload = await bot_tracker_get("storms/forts", server, params)

    def unpack_forts(value):
        if isinstance(value, list):
            return value, {}
        if not isinstance(value, dict):
            return [], {}
        rows = value.get("forts", value.get("items", value.get("data", value.get("results", []))))
        if isinstance(rows, dict):
            rows = rows.get("forts", rows.get("items", rows.get("data", rows.get("results", []))))
        meta = value.get("pagination", value)
        return (rows if isinstance(rows, list) else []), (meta if isinstance(meta, dict) else {})

    first_rows, meta = unpack_forts(first_payload)
    candidates = [meta]
    if isinstance(first_payload, dict):
        for key in ("meta", "pagination", "page", "data"):
            value = first_payload.get(key)
            if isinstance(value, dict):
                candidates.append(value)
                for nested_key in ("meta", "pagination"):
                    nested = value.get(nested_key)
                    if isinstance(nested, dict):
                        candidates.append(nested)

    total_pages_value = None
    total_count = None
    for candidate in candidates:
        for key in ("total_pages", "totalPages", "last_page", "lastPage", "last_page_number"):
            if candidate.get(key) is not None:
                total_pages_value = candidate.get(key)
                break
        if total_pages_value is None:
            for key in ("total_items_count", "total", "totalItemsCount", "total_count", "totalCount"):
                value = candidate.get(key)
                if isinstance(value, (int, float)):
                    total_count = int(value)
                    break
        if total_pages_value is not None:
            break
    if total_pages_value is None and total_count is not None:
        total_pages_value = max(1, (total_count + size - 1) // size)
    try:
        total_pages = max(1, min(int(total_pages_value), 200)) if total_pages_value is not None else None
    except (TypeError, ValueError):
        total_pages = None

    merged = {}
    def add_forts(rows):
        added = 0
        for item in rows:
            if not isinstance(item, dict):
                continue
            x, y = item.get("position_x"), item.get("position_y")
            identity = ("xy", x, y) if x is not None and y is not None else (
                "fallback", item.get("fort_uid") or item.get("id"),
                item.get("isle_id"), item.get("available_at")
            )
            if identity not in merged:
                added += 1
            merged[identity] = item
        return added

    add_forts(first_rows)
    pages_fetched = 1
    current_page = page + 1
    while pages_fetched < 200 and (total_pages is None or current_page <= total_pages):
        page_params = dict(params)
        page_params["page"] = current_page
        page_payload = await bot_tracker_get("storms/forts", server, page_params)
        page_rows, _ = unpack_forts(page_payload)
        added = add_forts(page_rows)
        pages_fetched += 1
        if not page_rows or (total_pages is None and added == 0):
            break
        current_page += 1
        await asyncio.sleep(0.25)

    forts = list(merged.values())

    # Sortuj według najbliższego ponownego udostępnienia.
    # Jeśli źródło nie zwraca available_at, wylicz termin wyłącznie
    # z jawnego czasu ostatniego ataku + 24 godziny.
    def parse_fort_time(value):
        if not value:
            return None
        try:
            parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=UTC)
            return parsed.astimezone(UTC)
        except (TypeError, ValueError):
            return None

    attack_time_fields = (
        "last_attack_at", "last_attacked_at", "last_attack_time",
        "last_battle_at", "last_burned_at", "burned_at", "attacked_at",
    )
    for fort in forts:
        available_value = (
            fort.get("available_at") or fort.get("unlock_at") or
            fort.get("next_available_at") or fort.get("respawn_at")
        )
        available_dt = parse_fort_time(available_value)
        if available_dt is None:
            for field in attack_time_fields:
                attacked_dt = parse_fort_time(fort.get(field))
                if attacked_dt is not None:
                    available_dt = attacked_dt + timedelta(hours=24)
                    fort["availability_rule"] = "last_attack_plus_24h"
                    break
        if available_dt is not None:
            fort["next_available_at"] = available_dt.isoformat().replace("+00:00", "Z")
            fort["available_in_seconds"] = max(0, int((available_dt - datetime.now(UTC)).total_seconds()))
        else:
            fort["next_available_at"] = None
            fort["available_in_seconds"] = None

    # Najbliższy termin na początku; rekordy bez wiarygodnej daty na końcu.
    forts.sort(key=lambda fort: (
        fort.get("available_in_seconds") is None,
        fort.get("available_in_seconds") if fort.get("available_in_seconds") is not None else float("inf"),
    ))
    if isinstance(first_payload, dict):
        payload = dict(first_payload)
        payload["forts"] = forts
        pagination = dict(meta)
        pagination.update({
            "pages_fetched": pages_fetched,
            "forts_merged": len(forts),
            "total_pages_detected": total_pages,
            "total_items_detected": total_count,
        })
        payload["pagination"] = pagination
    else:
        payload = {"forts": forts, "pagination": {
            "pages_fetched": pages_fetched, "forts_merged": len(forts),
            "total_pages_detected": total_pages, "total_items_detected": total_count,
        }}

    level_counts = {level: sum(1 for fort in forts if fort.get("isle_id") in ids)
                    for level, ids in level_map.items()}
    logging.info(
        "Storm forts scan %s: pages=%s total=%s availability=%s min_attacks=%s levels=%s",
        server.upper(), pages_fetched, len(forts), availability, min_attacks, selected or "all"
    )
    return {
        "data": payload,
        "server": server.upper(),
        "filters": {"availability": availability, "levels": selected or ["40","50","60","70","80"],
                    "min_attacks": min_attacks},
        "summary": {"total_forts": len(forts), "pages_fetched": pages_fetched,
                    "level_counts": level_counts, "availability": availability,
                    "min_attacks": min_attacks},
    }

@app.get("/api/bot/storms/isles")
async def bot_storm_isles(
    server: str = "E4K_PL1_BETA",
    occupier: str = "",
    page: int = 1,
    size: int = 500,
    state: int = 0,
    resource: int = 0,
    user: User = Depends(current_user),
):
    if page < 1 or size < 1 or size > 500 or state not in (0,1,2,3) or resource not in (0,1,2,3):
        raise HTTPException(400, "Nieprawidłowe filtry wysp sztormowych.")
    params = {"page": page, "size": size}
    if state:
        params["filterByState"] = state
    if occupier.strip():
        params["filterByOccupierName"] = occupier.strip()[:80]

    # Fetch every available page instead of silently showing only page 1.
    # Tracker's pagination metadata is preferred; if absent, continue while
    # full pages arrive. Deduplicate by stable island identity across pages.
    first_payload = await bot_tracker_get("storms/isles", server, params)
    def unpack_isles(value):
        if isinstance(value, list):
            return value, {}
        if not isinstance(value, dict):
            return [], {}
        rows = value.get("isles", value.get("items", value.get("data", value.get("results", []))))
        if isinstance(rows, dict):
            rows = rows.get("isles", rows.get("items", rows.get("data", rows.get("results", []))))
        meta = value.get("pagination", value)
        return (rows if isinstance(rows, list) else []), (meta if isinstance(meta, dict) else {})

    first_rows, meta = unpack_isles(first_payload)
    # Some Tracker responses nest pagination under data/meta; inspect common
    # wrappers before deciding whether the first page is the only page.
    meta_candidates = [meta]
    if isinstance(first_payload, dict):
        for key in ("meta", "pagination", "page", "data"):
            value = first_payload.get(key)
            if isinstance(value, dict):
                meta_candidates.append(value)
                for nested_key in ("meta", "pagination"):
                    nested = value.get(nested_key)
                    if isinstance(nested, dict):
                        meta_candidates.append(nested)

    total_pages_value = None
    total_count = None
    for candidate in meta_candidates:
        for key in ("total_pages", "totalPages", "last_page", "lastPage", "last_page_number"):
            if candidate.get(key) is not None:
                total_pages_value = candidate.get(key)
                break
        if total_pages_value is None:
            for key in ("total_items_count", "total", "totalItemsCount", "total_count", "totalCount"):
                value = candidate.get(key)
                if isinstance(value, (int, float)):
                    total_count = int(value)
                    break
        if total_pages_value is not None:
            break

    if total_pages_value is None and total_count is not None:
        total_pages_value = max(1, (total_count + size - 1) // size)
    try:
        total_pages = max(1, min(int(total_pages_value), 200)) if total_pages_value is not None else None
    except (TypeError, ValueError):
        total_pages = None

    merged = {}
    def add_isles(rows):
        added = 0
        for item in rows:
            if not isinstance(item, dict):
                continue
            # Storm isle coordinates are the unique identity; isle_id is only
            # the resource class (wood/stone/aquamarine), not a unique island ID.
            x, y = item.get("position_x"), item.get("position_y")
            identity = ("xy", x, y) if x is not None and y is not None else (
                "fallback",
                item.get("isle_uid") or item.get("island_id") or item.get("id"),
                item.get("isle_id"),
                item.get("occupier_name"),
                item.get("available_at"),
            )
            if identity not in merged:
                merged[identity] = item
                added += 1
            else:
                merged[identity] = item
        return added

    add_isles(first_rows)
    pages_fetched = 1
    current_page = page + 1
    # Trust reported pagination when available. Otherwise continue even when
    # the API caps page size below the requested size; stop on empty/repeated
    # pages, not on a short page.
    while pages_fetched < 200 and (total_pages is None or current_page <= total_pages):
        page_params = dict(params)
        page_params["page"] = current_page
        page_payload = await bot_tracker_get("storms/isles", server, page_params)
        page_rows, _ = unpack_isles(page_payload)
        added = add_isles(page_rows)
        pages_fetched += 1
        if not page_rows or (total_pages is None and added == 0):
            break
        current_page += 1
        await asyncio.sleep(0.25)

    all_isles = list(merged.values())
    allowed = {1:[3,6], 2:[1,4], 3:[2,5]}.get(resource)
    if allowed:
        all_isles = [item for item in all_isles if item.get("isle_id") in allowed]
    if isinstance(first_payload, dict):
        payload = dict(first_payload)
        payload["isles"] = all_isles
        payload["pagination"] = dict(meta)
        payload["pagination"].update({"pages_fetched": pages_fetched, "isles_merged": len(merged)})
    else:
        payload = {"isles": all_isles, "pagination": {"pages_fetched": pages_fetched, "isles_merged": len(merged)}}
    resource_counts = {str(isle_id): sum(1 for item in merged.values() if item.get("isle_id") == isle_id)
                       for isle_id in range(1, 7)}
    state_counts = {str(state_id): sum(1 for item in merged.values() if item.get("state") == state_id)
                    for state_id in range(0, 3)}
    filtered_resource_counts = {str(isle_id): sum(1 for item in all_isles if item.get("isle_id") == isle_id)
                                for isle_id in range(1, 7)}
    logging.info("Storm isles scan %s: pages=%s total=%s filtered=%s state=%s resource=%s",
                 server.upper(), pages_fetched, len(merged), len(all_isles), state, resource)
    return {"data": payload, "server": server.upper(),
            "filters": {"state": state, "resource": resource, "occupier": occupier.strip()},
            "summary": {
                "total_isles": len(merged),
                "returned_isles": len(all_isles),
                "resource_counts": resource_counts,
                "filtered_resource_counts": filtered_resource_counts,
                "state_counts": state_counts,
                "resource_types": {"1":"wood_small","2":"stone_small","3":"aquamarine_large",
                                   "4":"wood_large","5":"stone_large","6":"aquamarine_small"},
                "state_types": {"0":"free","1":"occupied","2":"respawning"}
            },
            "coverage": {"pages_fetched": pages_fetched, "isles_before_resource_filter": len(merged),
                         "isles_returned": len(all_isles), "pagination_reported": total_pages_value is not None}}


@app.get("/api/bot/castles/search/{name}")
async def bot_castle_search(name: str, server: str = "E4K_PL1_BETA", user: User = Depends(current_user)):
    if not name.strip() or len(name) > 100:
        raise HTTPException(400, "Podaj prawidłową nazwę zamku lub gracza.")
    return {"data": await bot_tracker_get("castle/search/" + quote(name.strip(), safe=""), server), "server": server.upper()}

@app.get("/api/bot/castles/{castle_id}/analysis")
async def bot_castle_analysis(castle_id: int, kingdom_id: int = 0, server: str = "E4K_PL1_BETA", user: User = Depends(current_user)):
    if castle_id <= 0 or kingdom_id < 0:
        raise HTTPException(400, "Nieprawidłowy identyfikator zamku lub królestwa.")
    return {"data": await bot_tracker_get(f"castle/analysis/{castle_id}", server, {"kingdomId": kingdom_id}), "server": server.upper()}

@app.get("/api/bot/player-ranking/{player_id}")
async def bot_player_ranking(player_id: int, server: str = "E4K_PL1_BETA", user: User = Depends(current_user)):
    if player_id <= 0:
        raise HTTPException(400, "Nieprawidłowy identyfikator gracza.")
    return {"data": await bot_tracker_get(f"statistics/ranking/player/{player_id}", server), "server": server.upper()}

@app.get("/api/bot/player-statistics/{player_id}")
async def bot_player_statistics(player_id: int, server: str = "E4K_PL1_BETA", user: User = Depends(current_user)):
    if player_id <= 0:
        raise HTTPException(400, "Nieprawidłowy identyfikator gracza.")
    return {"data": await bot_tracker_get(f"statistics/player/{player_id}", server), "server": server.upper()}



def _movement_rows(payload):
    if isinstance(payload, list):
        return payload
    if not isinstance(payload, dict):
        return []
    for key in ("movements", "items", "data", "results"):
        value = payload.get(key)
        if isinstance(value, list):
            return value
        if isinstance(value, dict):
            for nested in ("movements", "items", "results"):
                if isinstance(value.get(nested), list):
                    return value[nested]
    return []

def _alliance_matches(label: str, actual: str) -> bool:
    norm = lambda value: "".join(ch for ch in str(value or "").casefold() if ch.isalnum())
    a, b = norm(label), norm(actual)
    aliases = {
        "rb": ("re-born", "reborn", "rb"),
        "md": ("md",),
        "pijakialbionu": ("pijaki albionu", "pijakialbionu"),
    }
    candidates = aliases.get(a, (label,))
    return any(norm(candidate) == b or (len(norm(candidate)) > 3 and norm(candidate) in b) for candidate in candidates)

@app.get("/api/bot/movement-review/players")
async def bot_movement_review_players(alliance: str, server: str = "E4K_PL1_BETA", user: User = Depends(current_user)):
    if alliance not in ("RB", "MD", "Pijaki Albionu"):
        raise HTTPException(400, "Nieprawidłowy sojusz.")
    key = server.upper()
    cache = BOT_SUGGEST_CACHE.get(key) or load_persisted_bot_index(key)
    if cache:
        BOT_SUGGEST_CACHE[key] = cache
    mapping = (cache or {}).get("player_alliances") or {}
    if not mapping:
        if key not in BOT_SCAN_TASKS:
            BOT_SCAN_TASKS[key] = asyncio.create_task(_scan_server_for_suggestions(key))
        return {"server": key, "items": [], "count": 0, "ready": False,
                "message": "Indeks graczy nie zawiera jeszcze przypisania do sojuszy. Uruchomiono skan serwera."}
    names = sorted([name for name, guild in mapping.items() if _alliance_matches(alliance, guild)], key=str.casefold)
    return {"server": key, "alliance": alliance, "items": names, "count": len(names),
            "ready": True, "cached_at": cache.get("loaded")}

@app.get("/api/bot/movement-review")
async def bot_movement_review(
    server: str = "E4K_PL1_BETA", movement_type: int = 3,
    alliance: str = "", player: str = "", page: int = 1,
    user: User = Depends(current_user),
):
    if movement_type not in (1, 3) or page < 1 or page > 100:
        raise HTTPException(400, "Wybierz ataki lub wsparcie i poprawną stronę.")
    if alliance and alliance not in ("RB", "MD", "Pijaki Albionu"):
        raise HTTPException(400, "Nieprawidłowy sojusz.")
    if len(player) > 80:
        raise HTTPException(400, "Nazwa gracza jest zbyt długa.")
    key = server.upper()
    cache = BOT_SUGGEST_CACHE.get(key) or load_persisted_bot_index(key)
    if cache:
        BOT_SUGGEST_CACHE[key] = cache
    mapping = (cache or {}).get("player_alliances") or {}
    if alliance and not mapping:
        if key not in BOT_SCAN_TASKS:
            BOT_SCAN_TASKS[key] = asyncio.create_task(_scan_server_for_suggestions(key))
        raise HTTPException(503, "Indeks graczy i sojuszy jest budowany. Spróbuj ponownie po zakończeniu skanu.")
    params = {"page": page, "castleType": 1, "movementType": movement_type}
    payload, source, last_status = None, None, None
    for base_url in (BOT_API_BASE, "https://api-beta.gge-tracker.com/api/v1"):
        try:
            async with httpx.AsyncClient(timeout=18, follow_redirects=True) as client:
                response = await client.get(base_url + "/server/movements", headers=bot_headers(key), params=params)
            if response.status_code == 200:
                payload, source = response.json(), base_url
                break
            if response.status_code == 429:
                raise HTTPException(429, "API radaru ograniczyło liczbę zapytań. Spróbuj później.")
            last_status = response.status_code
        except HTTPException:
            raise
        except Exception:
            last_status = "connection_error"
    if payload is None:
        raise HTTPException(502, f"API radaru nie udostępniło danych (ostatni kod: {last_status}).")
    rows = _movement_rows(payload)
    def first_value(row, keys):
        for field in keys:
            value = row.get(field)
            if value not in (None, ""):
                return str(value)
        return ""
    sender_keys = ("attacker_name", "sender_name", "player_name", "owner_name", "source_player_name", "from_player_name", "origin_name")
    filtered = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        sender = first_value(row, sender_keys)
        if alliance and not _alliance_matches(alliance, mapping.get(sender, "")):
            continue
        if player and sender.casefold() != player.casefold():
            continue
        filtered.append(row)
    return {"server": key, "movement_type": movement_type, "alliance": alliance or "all",
            "player": player or "all", "count": len(filtered), "movements": filtered,
            "source": source, "page": page,
            "note": "Dane czasu i liczebności zależą od pól faktycznie zwracanych przez API."}

@app.get("/api/bot/radar/movements")
async def bot_radar_movements(
    server: str = "E4K_PL1_BETA",
    page: int = 1,
    castle_type: int = 1,
    movement_type: int = 3,
    user: User = Depends(current_user),
):
    if page < 1 or page > 100 or castle_type < 0 or movement_type < 0:
        raise HTTPException(400, "Nieprawidłowe filtry radaru.")
    params = {"page": page, "castleType": castle_type, "movementType": movement_type}
    # The original bot used the beta hostname. The public GGE Tracker API now
    # documents /server/movements on the primary API host; try it first and
    # keep the legacy host as a compatibility fallback.
    last_status = None
    for base_url in (BOT_API_BASE, "https://api-beta.gge-tracker.com/api/v1"):
        try:
            async with httpx.AsyncClient(timeout=18, follow_redirects=True) as client:
                response = await client.get(
                    base_url + "/server/movements",
                    headers=bot_headers(server),
                    params=params,
                )
            if response.status_code == 200:
                try:
                    payload = response.json()
                except Exception:
                    raise HTTPException(502, "API radaru zwróciło nieprawidłowy format danych.")
                return {"data": payload, "server": server.upper(), "source": base_url}
            if response.status_code == 429:
                raise HTTPException(429, "API radaru ograniczyło liczbę zapytań. Spróbuj później.")
            last_status = response.status_code
        except HTTPException:
            raise
        except Exception:
            last_status = "connection_error"
            continue
    if last_status == "connection_error":
        raise HTTPException(502, "Nie udało się połączyć z żadnym hostem API radaru.")
    raise HTTPException(502, f"API radaru nie udostępniło danych (ostatni kod: {last_status}).")



# Read-only calendar port from the GGE Assistant bot. No Discord alerts or guild settings.
CALENDAR_SOURCE_URL = "https://communityhub.goodgamestudios.com/newshube4k"
CALENDAR_EVENTS = {
    "samurai invasion": {"name":"Samuraje","start":"11:00","end":"09:00"},
    "nomad invasion": {"name":"Nomadzi","start":"11:00","end":"09:00"},
    "bloodcrow invasion": {"name":"Kruki krwi","start":"11:00","end":"09:00"},
    "war of the realms": {"name":"Wojna królestw","start":"11:00","end":"09:00"},
    "berimond": {"name":"Berimond","start":"11:00","end":"08:30"},
    "bladecoast": {"name":"Côte Tranchante","start":"11:00","end":"09:00"},
    "rift raid": {"name":"Raid Szczeliny","start":"11:00","end":"09:00"},
    "grand tournament": {"name":"Wielki Turniej","start":"11:00","end":"12:00"},
    "beyond the horizon": {"name":"Poza horyzontem","start":"11:00","end":"00:40"},
    "outer realms": {"name":"Zewnętrzne krainy","start":"11:00","end":"00:40"},
    "imperial patronage": {"name":"Cesarski patronat","start":"11:00","end":"09:30"},
    "grand nobility contest": {"name":"Wielki konkurs szlachectwa","start":"11:00","end":"09:00"},
}
CALENDAR_ALLIANCE_KEYS = {"grand tournament", "rift raid", "beyond the horizon"}
CALENDAR_CACHE = {"at": 0.0, "events": [], "last_error": None}
CALENDAR_LOCK = asyncio.Lock()

class _CalendarTextParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts = []
        self.skip_depth = 0
    def handle_starttag(self, tag, attrs):
        if tag.lower() in ("script", "style", "noscript"):
            self.skip_depth += 1
    def handle_endtag(self, tag):
        if tag.lower() in ("script", "style", "noscript") and self.skip_depth:
            self.skip_depth -= 1
    def handle_data(self, data):
        if not self.skip_depth and data.strip():
            self.parts.append(data.strip())

def _parse_calendar_html(html_text: str):
    parser = _CalendarTextParser()
    parser.feed(html_text)
    now = datetime.now(UTC)
    found, seen = [], set()
    current_key = None
    date_pattern = re.compile(r"(\d{2}[/.-]\d{2})[/.-]?\s*(?:-|à|to|au|–|—)\s*(\d{2}[/.-]\d{2})", re.I)
    for part in parser.parts:
        lower = part.casefold()
        matched = next((key for key in CALENDAR_EVENTS if key in lower), None)
        if matched:
            current_key = matched
        if not current_key:
            continue
        for start_s, end_s in date_pattern.findall(lower):
            try:
                start_s = start_s.replace(".", "/").replace("-", "/")
                end_s = end_s.replace(".", "/").replace("-", "/")
                meta = CALENDAR_EVENTS[current_key]
                start_dt = datetime.strptime(f"{start_s}/{now.year} {meta['start']}", "%d/%m/%Y %H:%M").replace(tzinfo=UTC)
                end_dt = datetime.strptime(f"{end_s}/{now.year} {meta['end']}", "%d/%m/%Y %H:%M").replace(tzinfo=UTC)
                if start_dt < now - timedelta(days=180):
                    start_dt = start_dt.replace(year=start_dt.year + 1)
                    end_dt = end_dt.replace(year=end_dt.year + 1)
                if end_dt < start_dt:
                    end_dt = end_dt.replace(year=end_dt.year + 1)
                uid = f"{current_key}_{int(start_dt.timestamp())}"
                if uid not in seen:
                    found.append({"id": hashlib.sha1(uid.encode()).hexdigest()[:8],
                                  "key": current_key, "name": meta["name"],
                                  "start": start_dt.isoformat(), "end": end_dt.isoformat()})
                    seen.add(uid)
            except (ValueError, OverflowError):
                continue
    return sorted(found, key=lambda event: event["start"])

async def _get_live_calendar(force: bool = False):
    now_ts = time.time()
    if not force and CALENDAR_CACHE["at"] and now_ts - CALENDAR_CACHE["at"] < 600:
        return CALENDAR_CACHE["events"]
    async with CALENDAR_LOCK:
        now_ts = time.time()
        if not force and CALENDAR_CACHE["at"] and now_ts - CALENDAR_CACHE["at"] < 600:
            return CALENDAR_CACHE["events"]
        try:
            async with httpx.AsyncClient(timeout=20, follow_redirects=True) as client:
                response = await client.get(CALENDAR_SOURCE_URL, headers={
                    "User-Agent":"Mozilla/5.0 (compatible; Empiremaps-Web/1.0)",
                    "Accept":"text/html,application/xhtml+xml"
                })
            if response.status_code != 200:
                CALENDAR_CACHE["last_error"] = f"Community Hub zwrócił HTTP {response.status_code}."
                if CALENDAR_CACHE["events"]:
                    return CALENDAR_CACHE["events"]
                raise HTTPException(502, CALENDAR_CACHE["last_error"])
            events = _parse_calendar_html(response.text)
            if not events:
                CALENDAR_CACHE["last_error"] = "Strona źródłowa nie zwróciła rozpoznawalnych wydarzeń. Parser wymaga aktualizacji."
                if CALENDAR_CACHE["events"]:
                    return CALENDAR_CACHE["events"]
            else:
                CALENDAR_CACHE.update({"events": events, "at": time.time(), "last_error": None})
            return CALENDAR_CACHE["events"]
        except HTTPException:
            raise
        except Exception as exc:
            CALENDAR_CACHE["last_error"] = str(exc)[:200]
            if CALENDAR_CACHE["events"]:
                return CALENDAR_CACHE["events"]
            raise HTTPException(502, "Nie udało się pobrać kalendarza z Community Hub.")


@app.get("/api/bot/targets/search")
async def bot_target_search(
    origin_player: str,
    server: str = "E4K_PL1_BETA",
    target_alliance: str = "",
    level_min: int = -1, level_max: int = -1,
    might_min: int = -1, might_max: int = -1,
    distance_min: float = -1, distance_max: float = -1,
    honor_min: int = -1, honor_max: int = -1,
    glory_min: int = -1, glory_max: int = -1,
    loot_min: int = -1, loot_max: int = -1,
    show_doves: bool = False, only_with_alliance: bool = False,
    excluded_alliances: str = "", activity_filter: str = "all",
    user: User = Depends(current_user),
):
    """Web port of the bot's configurable target radar, with bounded API fan-out."""
    origin_player = origin_player.strip()
    if not origin_player or len(origin_player) > 80:
        raise HTTPException(400, "Podaj nazwę gracza bazowego.")
    if activity_filter not in ("all", "active", "inactive"):
        raise HTTPException(400, "Nieprawidłowy filtr aktywności.")
    bounds = [
        (level_min, level_max, "poziomu"), (might_min, might_max, "mocy"),
        (distance_min, distance_max, "odległości"), (honor_min, honor_max, "honoru"),
        (glory_min, glory_max, "chwały"), (loot_min, loot_max, "łupu"),
    ]
    for low, high, label in bounds:
        if low != -1 and high != -1 and low > high:
            raise HTTPException(400, f"Minimum nie może być większe od maksimum ({label}).")
    if len(target_alliance) > 100 or len(excluded_alliances) > 1000:
        raise HTTPException(400, "Wartość filtra jest zbyt długa.")

    headers = bot_headers(server)
    base = BOT_API_BASE.rstrip("/")
    async with httpx.AsyncClient(timeout=12, follow_redirects=True) as client:
        async def fetch(path: str, params: dict | None = None, missing_ok: bool = False):
            response = await client.get(base + "/" + path.lstrip("/"), headers=headers, params=params)
            if response.status_code == 429:
                raise HTTPException(429, "API GGE Tracker ograniczyło liczbę zapytań. Spróbuj za chwilę.")
            if response.status_code == 404 and missing_ok:
                return None
            if response.status_code >= 400:
                raise HTTPException(502, f"GGE Tracker zwrócił błąd {response.status_code}.")
            try:
                return response.json()
            except Exception:
                raise HTTPException(502, "API GGE Tracker zwróciło nieprawidłowy format danych.")

        origin = await fetch("players/" + quote(origin_player, safe=""), missing_ok=True)
        if isinstance(origin, list):
            origin = origin[0] if origin else None
        if not isinstance(origin, dict):
            raise HTTPException(404, f"Nie znaleziono gracza bazowego: {origin_player}.")
        origin_name = str(origin.get("playerName") or origin.get("player_name") or origin.get("name") or origin_player)
        origin_castles = await fetch("castle/search/" + quote(origin_name, safe=""), missing_ok=True)
        if isinstance(origin_castles, dict):
            origin_castles = [origin_castles]
        origin_coords = None
        for castle in origin_castles if isinstance(origin_castles, list) else []:
            if not isinstance(castle, dict):
                continue
            kid = castle.get("kingdomId", castle.get("kingdom_id", -1))
            ctype = castle.get("type", castle.get("castle_type", -1))
            x = castle.get("positionX", castle.get("position_x", castle.get("x")))
            y = castle.get("positionY", castle.get("position_y", castle.get("y")))
            if str(kid) == "0" and str(ctype) == "1" and x is not None and y is not None:
                try:
                    origin_coords = (float(x), float(y))
                    break
                except (TypeError, ValueError):
                    continue
        if not origin_coords:
            raise HTTPException(404, "Nie znaleziono głównego zamku gracza bazowego (królestwo 0).")

        params = {
            "page": 1, "orderBy": "distance", "orderType": "ASC",
            "playerNameForDistance": origin_name,
            "minMight": might_min, "maxMight": might_max,
            "minHonor": honor_min, "maxHonor": honor_max,
            "minLoot": loot_min, "maxLoot": loot_max,
            "minLevel": -1, "minLegendaryLevel": -1,
            "maxLevel": -1, "maxLegendaryLevel": -1,
            "allianceFilter": 1 if only_with_alliance else -1,
            "protectionFilter": -1 if show_doves else 0,
            "banFilter": -1, "inactiveFilter": -1,
        }
        if activity_filter == "active":
            params["inactiveFilter"] = 0
        elif activity_filter == "inactive":
            params["inactiveFilter"] = 1
        if level_min != -1:
            if level_min <= 70:
                params["minLevel"] = level_min
            else:
                params["minLevel"] = 70
                params["minLegendaryLevel"] = level_min - 70
        if level_max != -1:
            if level_max <= 70:
                params["maxLevel"] = level_max
            else:
                params["maxLevel"] = 70
                params["maxLegendaryLevel"] = level_max - 70
        if target_alliance.strip():
            params["alliance"] = target_alliance.strip()

        first = await fetch("players", params)
        def unpack(payload):
            if isinstance(payload, list):
                return payload, {}
            if not isinstance(payload, dict):
                return [], {}
            rows = payload.get("players", payload.get("items", payload.get("data", [])))
            meta = payload.get("pagination", payload)
            return (rows if isinstance(rows, list) else []), (meta if isinstance(meta, dict) else {})
        first_rows, meta = unpack(first)
        total_pages = meta.get("total_pages", meta.get("totalPages", meta.get("last_page", 1))) or 1
        if meta.get("total") and not meta.get("total_pages") and not meta.get("totalPages"):
            try:
                total_pages = max(1, (int(meta["total"]) + 49) // 50)
            except (TypeError, ValueError):
                total_pages = 1
        try:
            total_pages = max(1, min(int(total_pages), 200))
        except (TypeError, ValueError):
            total_pages = 1

        pages = [(1, first_rows)]
        max_pages = min(total_pages, 12)
        for page_number in range(2, max_pages + 1):
            page_params = dict(params)
            page_params["page"] = page_number
            payload = await fetch("players", page_params)
            rows, _ = unpack(payload)
            pages.append((page_number, rows))

        excluded = {
            "".join(ch for ch in item.casefold() if ch.isalnum())
            for item in excluded_alliances.split(",") if item.strip()
        }
        semaphore = asyncio.Semaphore(6)
        checked_names = set()
        results = []
        async def evaluate(player):
            if not isinstance(player, dict):
                return None
            name = str(player.get("player_name") or player.get("name") or "").strip()
            if not name or name.casefold() == origin_name.casefold() or name.casefold() in checked_names:
                return None
            checked_names.add(name.casefold())
            alliance = player.get("alliance_name") or player.get("alliance") or ""
            if isinstance(alliance, dict):
                alliance = alliance.get("name", "")
            alliance = str(alliance or "")
            if alliance.startswith("[") and alliance.endswith("]"):
                alliance = alliance[1:-1]
            alliance_key = "".join(ch for ch in alliance.casefold() if ch.isalnum())
            if alliance_key in excluded or any(alliance_key == banned or banned in alliance_key for banned in excluded if banned):
                return None
            try:
                level = int(player.get("level") or 0)
                legendary = int(player.get("legendary_level") or 0)
                might = int(player.get("might_current") or 0)
                honor = int(player.get("honor") or 0)
                glory = int(player.get("current_fame", player.get("highest_fame", 0)) or 0)
                loot = int(player.get("loot_current") or 0)
            except (TypeError, ValueError):
                return None
            absolute_level = level + legendary
            for value, low, high in (
                (absolute_level, level_min, level_max), (might, might_min, might_max),
                (honor, honor_min, honor_max), (glory, glory_min, glory_max), (loot, loot_min, loot_max),
            ):
                if (low != -1 and value < low) or (high != -1 and value > high):
                    return None
            async with semaphore:
                castles = await fetch("castle/search/" + quote(name, safe=""), missing_ok=True)
            if isinstance(castles, dict):
                castles = [castles]
            coords = None
            for castle in castles if isinstance(castles, list) else []:
                if not isinstance(castle, dict):
                    continue
                if str(castle.get("kingdomId", castle.get("kingdom_id", -1))) == "0" and str(castle.get("type", castle.get("castle_type", -1))) == "1":
                    x = castle.get("positionX", castle.get("position_x", castle.get("x")))
                    y = castle.get("positionY", castle.get("position_y", castle.get("y")))
                    if x is not None and y is not None:
                        try:
                            coords = (float(x), float(y))
                            break
                        except (TypeError, ValueError):
                            pass
            if not coords:
                return None
            distance = ((coords[0] - origin_coords[0]) ** 2 + (coords[1] - origin_coords[1]) ** 2) ** 0.5
            if (distance_min != -1 and distance < distance_min) or (distance_max != -1 and distance > distance_max):
                return None
            peace_until = player.get("peace_disabled_at")
            has_protection = False
            if peace_until and str(peace_until).lower() != "null":
                try:
                    peace_dt = datetime.fromisoformat(str(peace_until).replace("Z", "+00:00"))
                    if peace_dt.tzinfo is None:
                        peace_dt = peace_dt.replace(tzinfo=UTC)
                    has_protection = peace_dt > datetime.now(UTC)
                except (TypeError, ValueError):
                    has_protection = False
            wall_terms = ("repos", "deuil", "hospitalisé", "rest", "hospital", "mourning", "ruhe", "krankenhaus")
            wall_warning = any(term in alliance.casefold() for term in wall_terms)
            return {
                "name": name, "alliance": alliance, "level": level, "legendary_level": legendary,
                "absolute_level": absolute_level, "might": might, "honor": honor, "glory": glory,
                "loot": loot, "distance": round(distance, 2), "x": coords[0], "y": coords[1],
                "peace_disabled_at": peace_until, "has_protection": has_protection,
                "wall_warning": wall_warning,
            }

        valid_count = 0
        scanned_pages = []
        for page_number, rows in pages:
            scanned_pages.append(page_number)
            evaluated = await asyncio.gather(*(evaluate(player) for player in rows))
            page_results = [item for item in evaluated if item]
            valid_count += len(page_results)
            results.extend(page_results)
            if len(results) >= 10:
                break
        results.sort(key=lambda item: item["distance"])
        return {
            "server": server.upper(), "origin_player": origin_name,
            "origin_coordinates": {"x": origin_coords[0], "y": origin_coords[1]},
            "results": results[:10], "valid_targets_found": valid_count,
            "scanned_pages": scanned_pages, "total_pages_available": total_pages,
            "truncated": len(scanned_pages) < total_pages,
        }

@app.get("/api/bot/player-history/{player_id}")
async def bot_player_history(player_id: int, player: str = "", server: str = "E4K_PL1_BETA", user: User = Depends(current_user)):
    if player_id <= 0 or len(player) > 80:
        raise HTTPException(400, "Nieprawidłowy identyfikator lub nazwa gracza.")
    async def safe_get(path: str, params: dict | None = None):
        try:
            return await bot_tracker_get(path, server, params)
        except HTTPException as exc:
            if exc.status_code in (404, 502):
                return {}
            raise
    names, alliances = await asyncio.gather(
        safe_get(f"updates/players/{player_id}/names"),
        safe_get(f"updates/players/{player_id}/alliances"),
    )
    movements = {}
    if player.strip():
        try:
            url = "https://api.gge-tracker.com/api/v1/server/movements"
            async with httpx.AsyncClient(timeout=15, follow_redirects=True) as client:
                response = await client.get(url, headers=bot_headers(server), params={
                    "page": 1, "castleType": 1, "movementType": 3,
                    "search": player.strip(), "searchType": "player",
                })
            if response.status_code == 200:
                movements = response.json()
            elif response.status_code not in (404, 429):
                raise HTTPException(502, f"GGE Tracker zwrócił błąd {response.status_code} przy historii ruchów.")
        except HTTPException:
            raise
        except Exception:
            movements = {}
    def rows(payload, key):
        if isinstance(payload, list):
            return payload
        if isinstance(payload, dict):
            value = payload.get(key, [])
            return value if isinstance(value, list) else []
        return []
    return {
        "player_id": player_id, "player": player, "server": server.upper(),
        "names": rows(names, "updates"),
        "alliances": rows(alliances, "updates"),
        "movements": rows(movements, "movements"),
        "partial": not bool(names) or not bool(alliances),
    }

async def _e4k_request(command: str, params: dict, server: str = "EmpirefourkingdomsExGG2_3"):
    if command == "ain":
        encoded = f"%22AID%22:{quote(str(params['AID']), safe='')}"
    else:
        encoded = quote(json.dumps(params, separators=(",", ":"))[1:-1], safe="")
    url = f"https://empire-api.fly.dev/{quote(server, safe='')}/{command}/{encoded}"
    async with httpx.AsyncClient(timeout=30, follow_redirects=True) as client:
        response = await client.get(url, headers={"Accept": "application/json", "User-Agent": "Empiremaps-E4K-readonly/1.0"})
    if response.status_code >= 400:
        raise RuntimeError(f"{command} HTTP {response.status_code}: {response.text[:250]}")
    payload = response.json()
    if not isinstance(payload, dict) or str(payload.get("return_code", payload.get("status"))) != "0":
        raise RuntimeError(f"{command}: API error {json.dumps(payload, ensure_ascii=False)[:350]}")
    return payload


async def _e4k_highscore(list_type: int):
    first_payload = await _e4k_request("hgh", {"LT": list_type, "LID": 1, "SV": "3"})
    def unpack(payload):
        content = payload.get("content") or payload.get("data") or {}
        rows = content.get("L", content.get("highscoreList", content.get("HL", content.get("players", content.get("items")))))
        total = int(content.get("LR", payload.get("LR", 0)) or 0)
        if not isinstance(rows, list) or not rows or total < 1:
            raise RuntimeError(f"hgh LT={list_type}: missing L/LR; keys={list(content)[:20]}")
        return rows, total
    first_rows, total = unpack(first_payload)
    profiles, seen = {}, {}
    starts = list(range(7, total + 1, 6))
    semaphore = asyncio.Semaphore(6)

    async def get_block(start):
        frame = start + 2
        async with semaphore:
            last_error = None
            for attempt in range(3):
                try:
                    payload = await _e4k_request("hgh", {"LT": list_type, "LID": 1, "SV": str(frame)})
                    rows, page_total = unpack(payload)
                    if page_total != total:
                        raise RuntimeError(f"hgh LT={list_type}: LR changed during scan ({total} -> {page_total})")
                    return frame, rows
                except Exception as exc:
                    last_error = exc
                    if attempt < 2:
                        await asyncio.sleep(1.5 * (attempt + 1))
            raise RuntimeError(f"hgh LT={list_type} SV={frame}: {last_error}")

    blocks = [(3, first_rows)]
    for offset in range(0, len(starts), 6):
        batch = starts[offset:offset + 6]
        blocks.extend(await asyncio.gather(*(get_block(start) for start in batch)))

    pages = 0
    for frame, rows in blocks:
        parsed = []
        for entry in rows:
            if not isinstance(entry, list) or len(entry) < 3:
                continue
            try:
                rank = int(entry[0])
            except (TypeError, ValueError):
                continue
            profile = next((v for v in reversed(entry) if isinstance(v, dict)), None)
            if profile is None and list_type == 11:
                alliance_tuple = next((v for v in entry if isinstance(v, list) and len(v) >= 2), None)
                if alliance_tuple:
                    profile = {"AID": alliance_tuple[0], "AN": alliance_tuple[1]}
            pid = profile.get("OID", profile.get("PID", profile.get("ID", profile.get("AID")))) if profile else None
            if pid is not None:
                parsed.append((rank, str(pid), profile))
        parsed.sort(key=lambda x: x[0])
        # The server shifts the final six-entry window left when the requested
        # offset reaches the end (e.g. SV=207 returns ranks 200-205 for LR=205).
        # Clamp the expected start so the overlapping tail page is validated,
        # not incorrectly rejected as a one-entry page.
        actual_start = min(frame - 2, max(1, total - 5))
        expected_end = min(total, actual_start + 5)
        expected = list(range(actual_start, expected_end + 1))
        ranks = [x[0] for x in parsed]
        if ranks != expected:
            raise RuntimeError(f"hgh LT={list_type}: incomplete SV={frame} block; got {ranks}, expected {expected}")
        for rank, pid, profile in parsed:
            if rank in profiles and profiles[rank][0] != pid:
                raise RuntimeError(f"hgh LT={list_type}: player changed at rank {rank}")
            if pid in seen and seen[pid] != rank:
                raise RuntimeError(f"hgh LT={list_type}: duplicate player ID {pid}")
            profiles[rank], seen[pid] = (pid, profile), rank
        pages += 1
    if len(profiles) != total:
        raise RuntimeError(f"hgh LT={list_type}: fetched {len(profiles)}/{total} ranks")
    return [(rank, pid, profile) for rank, (pid, profile) in sorted(profiles.items())], pages


async def _e4k_complete_players():
    # The E4K highscore LT=1 response already contains the authoritative
    # player ID, name, alliance and honor (OID/N/AN/H). Do not fan out to
    # hundreds of ain alliance requests: one failing alliance previously
    # aborted the entire server scan and left the database empty.
    ranked, pages = await _e4k_highscore(1)
    result = []
    for rank, pid, profile in ranked:
        name = profile.get("N") or profile.get("PN") or profile.get("NAME")
        if not name:
            continue
        honor_value = profile.get("H", profile.get("HONOR", profile.get("HONOUR")))
        try:
            honor = int(honor_value) if honor_value is not None else None
        except (TypeError, ValueError):
            honor = None
        result.append({
            "player_key": str(pid),
            "name": str(name),
            "alliance": str(profile.get("AN") or profile.get("alliance_name") or ""),
            "honor": honor,
            "rank": rank,
            "raw": profile,
        })
    if len(result) < 50:
        raise RuntimeError(f"hgh LT=1 returned too few player profiles: {len(result)}")
    return result, pages, 0



HONOR_TASKS: dict[str, asyncio.Task] = {}
HONOR_SCAN_STATUS: dict[str, dict] = {}
HONOR_HISTORY_IMPORT_TASKS: dict[str, asyncio.Task] = {}
HONOR_HISTORY_IMPORT_STATUS: dict[str, dict] = {}
EMPIRENEW_HONOR_HISTORY_URL = "https://raw.githubusercontent.com/marwlo-ops/Empirenew/main/data/server-intel-history.json"


async def _iter_json_array_from_stream(url: str, array_key: str):
    """Stream one top-level JSON array without downloading the huge players section."""
    decoder = json.JSONDecoder()
    buffer = ""
    found = False
    async with httpx.AsyncClient(timeout=httpx.Timeout(180.0, connect=20.0), follow_redirects=True) as client:
        async with client.stream("GET", url, headers={"Accept": "application/json"}) as response:
            response.raise_for_status()
            async for chunk in response.aiter_text():
                buffer += chunk
                if not found:
                    marker = json.dumps(array_key) + ":"
                    pos = buffer.find(marker)
                    if pos < 0:
                        if len(buffer) > 1024 * 1024:
                            buffer = buffer[-4096:]
                        continue
                    start = buffer.find("[", pos + len(marker))
                    if start < 0:
                        continue
                    buffer = buffer[start + 1:]
                    found = True
                while True:
                    buffer = buffer.lstrip()
                    if buffer.startswith(","):
                        buffer = buffer[1:]
                        continue
                    if buffer.startswith("]"):
                        return
                    if not buffer:
                        break
                    try:
                        item, end = decoder.raw_decode(buffer)
                    except json.JSONDecodeError:
                        break
                    yield item
                    buffer = buffer[end:]
            if not found:
                raise RuntimeError(f"Nie znaleziono tablicy {array_key} w historii Empirenew")


def _parse_history_timestamp(value):
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=UTC)
        return parsed.astimezone(UTC).timestamp()
    except (TypeError, ValueError):
        return None


async def _run_honor_history_import(key: str):
    status = {"running": True, "imported": 0, "source": "Empirenew server-intel-history.json", "warning": None}
    HONOR_HISTORY_IMPORT_STATUS[key] = status
    cutoff = time.time() - 7 * 86400
    try:
        imported = 0
        with SessionLocal() as db:
            async for item in _iter_json_array_from_stream(EMPIRENEW_HONOR_HISTORY_URL, "events"):
                if not isinstance(item, dict) or item.get("kind") != "honor_delta":
                    continue
                observed = _parse_history_timestamp(item.get("detected_at"))
                if observed is None:
                    continue
                # Source history is newest-first; stop once the seven-day window is crossed.
                if observed < cutoff:
                    break
                pid = str(item.get("player_id") or "")
                delta = int(item.get("delta") or 0)
                before = item.get("previous_value")
                after = item.get("current_value")
                if not pid or not delta or before is None or after is None:
                    continue
                exists = db.query(HonorChangeEvent.id).filter(
                    HonorChangeEvent.server == key,
                    HonorChangeEvent.player_key == pid,
                    HonorChangeEvent.observed_at == observed,
                    HonorChangeEvent.delta == delta,
                    HonorChangeEvent.before_honor == int(before),
                    HonorChangeEvent.after_honor == int(after)
                ).first()
                if exists:
                    continue
                db.add(HonorChangeEvent(
                    server=key, player_key=pid,
                    player_name=str(item.get("player") or "Nieznany gracz")[:100],
                    alliance=str(item.get("alliance_name") or "")[:120],
                    delta=delta, before_honor=int(before), after_honor=int(after),
                    observed_at=observed, pair_key="import"
                ))
                imported += 1
                if imported % 250 == 0:
                    db.commit()
                    status["imported"] = imported
            db.commit()
        status.update({"running": False, "imported": imported, "finished_at": datetime.now(UTC).isoformat()})
    except Exception as exc:
        logging.exception("Honor history import failed for %s", key)
        status.update({"running": False, "warning": str(exc)[:400], "finished_at": datetime.now(UTC).isoformat()})


async def _run_honor_scan(key: str):
    status = {"running": True, "refreshed": False, "players_scanned": 0, "pages": 0,
              "warning": None, "source": "Empire API: hgh + ain", "started_at": datetime.now(UTC).isoformat()}
    HONOR_SCAN_STATUS[key] = status
    try:
        fetched, pages, alliance_count = await _e4k_complete_players()
        normalized = {p["player_key"]: p for p in fetched if p["honor"] is not None}
        if len(normalized) < 50:
            raise RuntimeError(f"Too few honor records: {len(normalized)}; snapshot left unchanged")
        now = time.time()
        with SessionLocal() as db:
            previous = {x.player_key: x for x in db.query(HonorSnapshot).filter(HonorSnapshot.server == key).all()}
            changes = []
            for pid, current in normalized.items():
                old = previous.get(pid)
                if old:
                    delta = current["honor"] - int(old.honor)
                    if delta:
                        changes.append({"player_key": pid, **current, "delta": delta,
                                        "before": int(old.honor), "after": current["honor"]})
                    old.player_name, old.alliance = current["name"], current["alliance"]
                    old.honor, old.observed_at = current["honor"], now
                else:
                    db.add(HonorSnapshot(server=key, player_key=pid, player_name=current["name"],
                        alliance=current["alliance"], honor=current["honor"], observed_at=now))
            losses, gains = {}, {}
            for item in changes:
                (gains if item["delta"] > 0 else losses).setdefault(abs(item["delta"]), []).append(item)
            paired_loss, paired_gain = set(), set()
            for amount in set(losses).intersection(gains):
                for loss, gain in zip(losses[amount], gains[amount]):
                    pair_key = f"scan-pair:{key}:{int(now)}:{amount}:{loss['player_key']}:{gain['player_key']}"
                    for item in (loss, gain):
                        db.add(HonorChangeEvent(server=key, player_key=item["player_key"], player_name=item["name"],
                            alliance=item["alliance"], delta=item["delta"], before_honor=item["before"],
                            after_honor=item["after"], observed_at=now, pair_key=pair_key))
                    paired_loss.add(loss["player_key"]); paired_gain.add(gain["player_key"])
            for item in changes:
                if item["player_key"] not in paired_loss and item["player_key"] not in paired_gain:
                    db.add(HonorChangeEvent(server=key, player_key=item["player_key"], player_name=item["name"],
                        alliance=item["alliance"], delta=item["delta"], before_honor=item["before"],
                        after_honor=item["after"], observed_at=now, pair_key="scan"))
            # Keep only seven days of detailed events; snapshots remain as the comparison baseline.
            db.query(HonorChangeEvent).filter(
                HonorChangeEvent.server == key,
                HonorChangeEvent.observed_at < now - 7 * 86400
            ).delete(synchronize_session=False)
            db.commit()
        HONOR_SCAN_STATUS[key] = {"running": False, "refreshed": True, "players_scanned": len(fetched),
            "players_with_honor": len(normalized), "pages": pages, "alliances": alliance_count,
            "warning": None, "source": "Empire API: hgh + ain", "finished_at": datetime.now(UTC).isoformat()}
    except Exception as exc:
        logging.exception("E4K honor scan failed for %s", key)
        HONOR_SCAN_STATUS[key] = {"running": False, "refreshed": False, "players_scanned": 0,
            "pages": 0, "warning": str(exc)[:400], "source": "Empire API: hgh + ain",
            "finished_at": datetime.now(UTC).isoformat()}
    finally:
        HONOR_TASKS.pop(key, None)


@app.get("/api/bot/honor-changes")
async def bot_honor_changes(server: str = "E4K_PL1_BETA", refresh: bool = False, limit: int = 500, user: User = Depends(current_user)):
    """Historia honoru z pełnych rosterów E4K; skan działa w tle."""
    if not re.fullmatch(r"[A-Za-z0-9_-]{2,40}", server):
        raise HTTPException(400, "Nieprawidłowy serwer.")
    key = server.upper()
    limit = max(50, min(int(limit), 20000))
    importer = HONOR_HISTORY_IMPORT_TASKS.get(key)
    if importer is None:
        HONOR_HISTORY_IMPORT_STATUS[key] = {"running": True, "imported": 0, "source": "Empirenew history"}
        HONOR_HISTORY_IMPORT_TASKS[key] = asyncio.create_task(_run_honor_history_import(key))
    if refresh:
        task = HONOR_TASKS.get(key)
        if task is None or task.done():
            HONOR_SCAN_STATUS[key] = {"running": True, "refreshed": False, "players_scanned": 0,
                "pages": 0, "warning": None, "source": "Empire API: hgh + ain"}
            HONOR_TASKS[key] = asyncio.create_task(_run_honor_scan(key))
    cutoff = time.time() - 7 * 86400
    with SessionLocal() as db:
        events = db.query(HonorChangeEvent).filter(
            HonorChangeEvent.server == key, HonorChangeEvent.observed_at >= cutoff).order_by(
            HonorChangeEvent.observed_at.desc(), HonorChangeEvent.id.desc()).limit(limit).all()
        tracked = db.query(HonorSnapshot).filter(HonorSnapshot.server == key).count()
        latest = db.query(HonorSnapshot.observed_at).filter(HonorSnapshot.server == key).order_by(HonorSnapshot.observed_at.desc()).first()
        current = db.query(HonorSnapshot).filter(HonorSnapshot.server == key).order_by(
            HonorSnapshot.honor.desc(), HonorSnapshot.player_name.asc()).all()
        current_rows = [{"player_key": x.player_key, "player": x.player_name, "alliance": x.alliance, "honor": x.honor,
                         "observed_at": x.observed_at} for x in current]
        rows = [{"id": e.id, "player_key": e.player_key, "player": e.player_name, "alliance": e.alliance, "delta": e.delta,
                 "before": e.before_honor, "after": e.after_honor, "observed_at": e.observed_at,
                 "pair_key": e.pair_key or None} for e in events]
        totals = db.query(
            HonorChangeEvent.player_key,
            func.coalesce(func.sum(case((HonorChangeEvent.delta > 0, HonorChangeEvent.delta), else_=0)), 0),
            func.coalesce(func.sum(case((HonorChangeEvent.delta < 0, -HonorChangeEvent.delta), else_=0)), 0),
            func.coalesce(func.sum(HonorChangeEvent.delta), 0),
            func.count(HonorChangeEvent.id)
        ).filter(
            HonorChangeEvent.server == key,
            HonorChangeEvent.observed_at >= cutoff
        ).group_by(HonorChangeEvent.player_key).all()
    summaries = {}
    for player in current_rows:
        pid = str(player["player_key"])
        summaries[pid] = {"player_key": pid, "player": player["player"], "alliance": player["alliance"],
            "honor": player["honor"], "gain_total": 0, "loss_total": 0, "net_total": 0,
            "change_count": 0, "last_change_at": None}
    for event in rows:
        pid = str(event["player_key"])
        summary = summaries.setdefault(pid, {"player_key": pid, "player": event["player"], "alliance": event["alliance"],
            "honor": event["after"], "gain_total": 0, "loss_total": 0, "net_total": 0,
            "change_count": 0, "last_change_at": None})
        delta = int(event["delta"])
        summary["gain_total"] += max(delta, 0)
        summary["loss_total"] += abs(min(delta, 0))
        summary["net_total"] += delta
        summary["change_count"] += 1
        if summary["last_change_at"] is None or float(event["observed_at"]) > summary["last_change_at"]:
            summary["last_change_at"] = float(event["observed_at"])
            summary["player"], summary["alliance"], summary["honor"] = event["player"], event["alliance"], event["after"]
    for pid, gained, lost, net, count in totals:
        summary = summaries.get(str(pid))
        if summary is None:
            continue
        summary["gain_total"] = int(gained or 0)
        summary["loss_total"] = int(lost or 0)
        summary["net_total"] = int(net or 0)
        summary["change_count"] = int(count or 0)
    paired = {}
    for row in rows:
        if row["pair_key"]:
            paired.setdefault(row["pair_key"], []).append(row)
    scan = HONOR_SCAN_STATUS.get(key, {"running": False, "refreshed": False, "players_scanned": 0,
        "pages": 0, "warning": None, "source": "Empire API: hgh + ain"})
    history_import = HONOR_HISTORY_IMPORT_STATUS.get(key, {"running": False, "imported": 0})
    return {"server": key, "events": rows, "current_players": current_rows,
            "player_summaries": sorted(summaries.values(), key=lambda x: x["player"].casefold()),
            "pairs": [v for v in paired.values() if len(v) == 2],
            "players_tracked": tracked, "last_scan": latest[0] if latest else None,
            "scan": scan, "history_import": history_import, "history_window_days": 7}


@app.get("/api/bot/calendar")
async def bot_calendar(view: str = "main", refresh: bool = False, user: User = Depends(current_user)):
    if view not in ("main", "future", "alliance"):
        raise HTTPException(400, "Nieprawidłowy widok kalendarza.")
    events = await _get_live_calendar(force=refresh)
    now = datetime.now(UTC)
    visible = []
    for event in events:
        start_dt = datetime.fromisoformat(event["start"])
        end_dt = datetime.fromisoformat(event["end"])
        if end_dt < now:
            continue
        if view == "future" and not (start_dt > now and start_dt - now <= timedelta(days=7)):
            continue
        if view == "alliance" and event["key"] not in CALENDAR_ALLIANCE_KEYS:
            continue
        visible.append(event)
    return {"view": view, "events": visible, "total": len(visible),
            "updated_at": datetime.fromtimestamp(CALENDAR_CACHE["at"], UTC).isoformat() if CALENDAR_CACHE["at"] else None,
            "source": CALENDAR_SOURCE_URL, "warning": CALENDAR_CACHE["last_error"]}



# Web Push: powiadomienia o fortecach i wyspach.
class PushSubscribeBody(BaseModel):
    subscription: dict
class PushWatchBody(BaseModel):
    endpoint: str
    target: dict
class PushTestBody(BaseModel):
    endpoint: str

def _push_ready():
    return bool(os.getenv("VAPID_PUBLIC_KEY") and os.getenv("VAPID_PRIVATE_KEY"))

def _push_send(subscription: dict, payload: dict):
    from pywebpush import webpush
    private_key = os.getenv("VAPID_PRIVATE_KEY", "").replace("\\n", "\n")
    return webpush(subscription_info=subscription, data=json.dumps(payload, ensure_ascii=False),
        vapid_private_key=private_key,
        vapid_claims={"sub": os.getenv("VAPID_SUBJECT", "mailto:admin@empiremaps.app")}, ttl=180)

@app.get("/api/push/config")
def push_config():
    return {"enabled": _push_ready(), "public_key": os.getenv("VAPID_PUBLIC_KEY", "")}

@app.post("/api/push/subscribe")
def push_subscribe(body: PushSubscribeBody):
    sub = body.subscription
    endpoint = str(sub.get("endpoint", ""))
    if not endpoint.startswith("https://") or not isinstance(sub.get("keys"), dict):
        raise HTTPException(400, "Nieprawidłowa subskrypcja powiadomień.")
    with SessionLocal() as db:
        row = db.get(PushSubscription, endpoint)
        if row:
            row.subscription_json = json.dumps(sub)
            row.updated_at = datetime.now(UTC)
        else:
            db.add(PushSubscription(endpoint=endpoint, subscription_json=json.dumps(sub), targets_json="[]"))
        db.commit()
    return {"ok": True, "endpoint": endpoint, "push_enabled": _push_ready()}

@app.get("/api/push/watches")
def push_watches(endpoint: str):
    with SessionLocal() as db:
        row = db.get(PushSubscription, endpoint)
        return {"items": json.loads(row.targets_json or "[]") if row else []}

@app.post("/api/push/watch")
def push_watch(body: PushWatchBody):
    target = body.target
    if target.get("kind") not in ("fortress", "island") or not target.get("key"):
        raise HTTPException(400, "Nieprawidłowy obiekt do obserwowania.")
    with SessionLocal() as db:
        row = db.get(PushSubscription, body.endpoint)
        if not row:
            raise HTTPException(404, "Najpierw włącz powiadomienia na tym urządzeniu.")
        items = json.loads(row.targets_json or "[]")
        target["server"] = str(target.get("server") or "E4K_PL1_BETA").upper()
        target["added_at"] = datetime.now(UTC).isoformat()
        target["notified_for"] = None
        items = [x for x in items if not (x.get("key") == target["key"] and x.get("server") == target["server"])]
        items.append(target)
        row.targets_json = json.dumps(items, ensure_ascii=False)
        row.updated_at = datetime.now(UTC)
        db.commit()
    return {"ok": True, "items": items}

@app.delete("/api/push/watch")
def push_unwatch(endpoint: str, key: str):
    with SessionLocal() as db:
        row = db.get(PushSubscription, endpoint)
        if row:
            items = json.loads(row.targets_json or "[]")
            row.targets_json = json.dumps([x for x in items if x.get("key") != key], ensure_ascii=False)
            row.updated_at = datetime.now(UTC)
            db.commit()
    return {"ok": True}

@app.post("/api/push/test")
def push_test(body: PushTestBody):
    if not _push_ready():
        raise HTTPException(503, "Serwer powiadomień nie ma skonfigurowanych kluczy VAPID.")
    with SessionLocal() as db:
        row = db.get(PushSubscription, body.endpoint)
        if not row: raise HTTPException(404, "Brak subskrypcji tego urządzenia.")
        sub = json.loads(row.subscription_json)
    try:
        _push_send(sub, {"title":"Empiremaps — test","body":"Powiadomienia działają na tym urządzeniu.","url":"/","tag":"empiremaps-test"})
    except Exception as exc:
        raise HTTPException(502, "Nie udało się wysłać testowego powiadomienia: " + str(exc)[:160])
    return {"ok": True}

def _push_rows(payload, keys):
    if isinstance(payload, list): return payload
    if isinstance(payload, dict):
        for key in keys:
            value = payload.get(key)
            if isinstance(value, list): return value
            if isinstance(value, dict):
                for nested in keys:
                    if isinstance(value.get(nested), list): return value[nested]
    return []

def _push_identity(kind, item):
    x, y = item.get("position_x"), item.get("position_y")
    return f"f:{item.get('kid')}:{x}:{y}" if kind == "fortress" else f"i:{item.get('isle_id')}:{x}:{y}"

def _push_unlock(kind, item):
    raw = item.get("effective_cooldown_until") or item.get("cooldown_until") or item.get("available_at")
    if kind == "island" and not raw:
        captured = item.get("captured_at") or item.get("occupied_at") or item.get("occupation_started_at") or item.get("capturedAt") or item.get("occupiedAt")
        if captured:
            try:
                start = datetime.fromisoformat(str(captured).replace("Z", "+00:00"))
                if start.tzinfo is None: start = start.replace(tzinfo=UTC)
                raw = (start + timedelta(hours=42 if int(item.get("isle_id") or 0) in (1,2,6) else 90)).isoformat()
            except Exception: pass
    if not raw: return None
    try:
        dt = datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
        if dt.tzinfo is None: dt = dt.replace(tzinfo=UTC)
        return dt.astimezone(UTC)
    except Exception: return None

async def _push_monitor_loop():
    while True:
        try:
            with SessionLocal() as db:
                records = db.scalars(select(PushSubscription)).all()
                snapshots = [(r.endpoint, json.loads(r.subscription_json), json.loads(r.targets_json or "[]")) for r in records]
            groups = {}
            for endpoint, sub, targets in snapshots:
                for target in targets:
                    groups.setdefault((target.get("server","E4K_PL1_BETA"),target.get("kind")), []).append((endpoint,sub,target))
            current = {}
            for (server,kind) in groups:
                try:
                    if kind == "fortress":
                        payload = await bot_tracker_get("dungeons",server,{"page":1,"size":500})
                        rows = _push_rows(payload,("dungeons","items","data","results"))
                    else:
                        payload = await bot_tracker_get("storms/isles",server,{"page":1,"size":500,"state":0,"resource":0})
                        rows = _push_rows(payload,("isles","items","data","results"))
                    current[(server,kind)] = {_push_identity(kind,x):x for x in rows if isinstance(x,dict)}
                except Exception as exc:
                    logging.warning("Push monitor refresh %s/%s: %s",server,kind,exc)
            for endpoint,sub,target in [entry for values in groups.values() for entry in values]:
                kind,server,key = target.get("kind"),target.get("server","E4K_PL1_BETA"),target.get("key")
                item = current.get((server,kind),{}).get(key)
                if not item: continue
                unlock = _push_unlock(kind,item)
                if not unlock: continue
                now = datetime.now(UTC)
                seconds = (unlock-now).total_seconds()
                marker = unlock.isoformat()
                if -60 <= seconds <= 75 and target.get("notified_for") != marker:
                    kingdom = {1:"Piaski",2:"Lodowa Kraina",3:"Szczyty Ognia"}.get(item.get("kid"),"Wyspy sztormowe" if kind=="island" else "Fortece")
                    coords = f"{item.get('position_x','?')}:{item.get('position_y','?')}"
                    title = "Forteca ponownie dostępna" if kind=="fortress" else "Wyspa ponownie dostępna"
                    message = f"{kingdom} • {coords} • {unlock.astimezone().strftime('%H:%M:%S')}"
                    try:
                        await asyncio.to_thread(_push_send,sub,{"title":title,"body":message,"url":"/","tag":"empiremaps-"+key})
                        target["notified_for"] = marker
                        with SessionLocal() as db:
                            row = db.get(PushSubscription,endpoint)
                            if row:
                                saved = json.loads(row.targets_json or "[]")
                                for entry in saved:
                                    if entry.get("key")==key and entry.get("server")==server: entry["notified_for"]=marker
                                row.targets_json = json.dumps(saved,ensure_ascii=False)
                                db.commit()
                    except Exception as exc:
                        logging.warning("Push send failed: %s",str(exc)[:160])
        except Exception:
            logging.exception("Push monitor loop error")
        await asyncio.sleep(60)

async def _honor_monitor_loop():
    """Keep a rolling seven-day honor change feed for the complete E4K PL1 BETA server."""
    key = "E4K_PL1_BETA"
    # Start the one-time seven-day history import as soon as the service boots.
    if key not in HONOR_HISTORY_IMPORT_TASKS:
        HONOR_HISTORY_IMPORT_STATUS[key] = {"running": True, "imported": 0, "source": "Empirenew history"}
        HONOR_HISTORY_IMPORT_TASKS[key] = asyncio.create_task(_run_honor_history_import(key))
    # Take a baseline/update immediately, then keep checking at a bounded cadence.
    while True:
        try:
            task = HONOR_TASKS.get(key)
            if task is None or task.done():
                HONOR_SCAN_STATUS[key] = {
                    "running": True, "refreshed": False, "players_scanned": 0,
                    "pages": 0, "warning": None, "source": "Empire API: hgh + ain",
                    "started_at": datetime.now(UTC).isoformat()
                }
                HONOR_TASKS[key] = asyncio.create_task(_run_honor_scan(key))
        except Exception:
            logging.exception("Honor monitor scheduler error")
        await asyncio.sleep(900)


@app.on_event("startup")
async def start_honor_monitor():
    if not getattr(app.state, "honor_monitor", None):
        app.state.honor_monitor = asyncio.create_task(_honor_monitor_loop())


@app.on_event("startup")
async def start_push_monitor():
    if not getattr(app.state,"push_monitor",None):
        app.state.push_monitor = asyncio.create_task(_push_monitor_loop())


@app.get("/api/features")
def features(user: User = Depends(current_user)):
    return {
        "available": ["player_profile","alliance_profile","server_statistics","fortress_history","event_calendar"],
        "in_development": ["live_map","target_radar","fortress_scanner","storm_islands","rankings","web_notifications"],
        "note": "Funkcje zewnętrzne wymagają dostępności GGE Tracker i prawidłowego serwera."
    }

@app.middleware("http")
async def prevent_stale_app_shell(request, call_next):
    response = await call_next(request)
    path = request.url.path
    if path == "/" or path.endswith(".html") or path == "/sw.js":
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
        response.headers["Pragma"] = "no-cache"
        response.headers["Expires"] = "0"
    return response

if SITE.exists():
    app.mount("/", StaticFiles(directory=str(SITE), html=True), name="site")
