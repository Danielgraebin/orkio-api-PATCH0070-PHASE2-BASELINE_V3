from __future__ import annotations

import os
import time
import json
from typing import Optional, Any, Dict, List

from fastapi import FastAPI, HTTPException, Depends, Header, UploadFile, File, Form, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy.orm import Session
from sqlalchemy import select, func, desc, text

from .db import get_db
from .models import Tenant, User, Thread, Message, File as DbFile, FileText, FileChunk, AuditLog
from .security import (
    new_id, hash_password, verify_password, encode_token,
    get_current_user_claims, require_admin_key, admin_settings,
)
from .ingest import extract_text_from_bytes, chunk_text
from .retrieval import keyword_retrieve

VERSION = "2.0.0"

def _ms() -> int:
    return int(time.time() * 1000)

def _now_s() -> int:
    return int(time.time())

def _env(name: str, default: str = "") -> str:
    return (os.getenv(name, default) or "").strip()

def _env_int(name: str, default: int) -> int:
    try:
        return int(_env(name, str(default)))
    except Exception:
        return default

def _cors_origins() -> List[str]:
    raw = _env("CORS_ORIGINS", "")
    if not raw:
        return []
    return [o.strip() for o in raw.split(",") if o.strip()]

def audit(
    db: Session,
    org_slug: str,
    user_id: Optional[str],
    action: str,
    path: Optional[str] = None,
    status_code: Optional[int] = None,
    latency_ms: Optional[int] = None,
    meta: Optional[Dict[str, Any]] = None,
    request_id: Optional[str] = None,
):
    a = AuditLog(
        id=new_id(),
        org_slug=org_slug,
        user_id=user_id,
        action=action,
        meta=json.dumps(meta or {}, ensure_ascii=False),
        request_id=request_id,
        path=path,
        status_code=status_code,
        latency_ms=latency_ms,
        created_at=_ms(),
    )
    db.add(a)
    db.commit()

def ensure_tenant(db: Session, slug: str):
    slug = (slug or "public").strip() or "public"
    t = db.get(Tenant, slug)
    if not t:
        db.add(Tenant(slug=slug, name=slug, created_at=_ms()))
        db.commit()

def get_current_user(
    db: Session = Depends(get_db),
    authorization: Optional[str] = Header(default=None),
) -> User:
    claims = get_current_user_claims(authorization)
    user_id = claims.get("sub") or claims.get("user_id")
    org = claims.get("tenant") or claims.get("org") or claims.get("org_slug") or "public"
    if not user_id:
        raise HTTPException(status_code=401, detail="Token inválido.")
    u = db.get(User, user_id)
    if not u or u.org_slug != org:
        raise HTTPException(status_code=401, detail="Usuário inválido.")
    return u

def is_admin_user(u: User) -> bool:
    return (u.role or "user").lower() == "admin"

def require_admin(
    user: Optional[User],
    x_admin_key: Optional[str],
):
    # allow either admin role or ADMIN_API_KEY
    if user and is_admin_user(user):
        return
    require_admin_key(x_admin_key)

# ---------- Schemas ----------
class HealthResp(BaseModel):
    status: str
    db: str
    rag: str
    version: str

class RegisterReq(BaseModel):
    tenant: str = Field(default="public")
    email: EmailStr
    name: str
    password: str = Field(min_length=6)

class LoginReq(BaseModel):
    tenant: str = Field(default="public")
    email: EmailStr
    password: str

class UserOut(BaseModel):
    id: str
    email: EmailStr
    name: str
    role: str

class TokenResp(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: UserOut

class ThreadCreateReq(BaseModel):
    title: str = Field(default="Nova conversa")

class ThreadOut(BaseModel):
    id: str
    title: str
    created_at: int

class MessageCreateReq(BaseModel):
    thread_id: str
    content: str

class MessageOut(BaseModel):
    id: str
    role: str
    content: str
    created_at: int

class ChatReq(BaseModel):
    thread_id: Optional[str] = None
    message: str
    top_k: int = 6

class ChatResp(BaseModel):
    answer: str
    citations: List[Dict[str, Any]] = []
    thread_id: str

class UploadResp(BaseModel):
    file_id: str
    filename: str
    status: str
    extracted_chars: int

# ---------- App ----------
app = FastAPI(title="Orkio API", version=VERSION)

@app.on_event("startup")
def _startup_check():
    # Fail-fast on startup (not import-time) with clear errors.
    # Nota: CORS pode ser ajustado após o primeiro deploy; não derrubamos o serviço por CORS vazio.
    if _env("APP_ENV","development").lower() == "production":
        if not _env("JWT_SECRET",""):
            raise RuntimeError("JWT_SECRET ausente.")
        if not _env("DATABASE_URL",""):
            raise RuntimeError("DATABASE_URL ausente.")

# CORS
origins = _cors_origins()
if origins:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

@app.get("/api/health", response_model=HealthResp)
def health(db: Session = Depends(get_db)):
    db_ok = "ok"
    try:
        db.execute(text("SELECT 1"))
    except Exception:
        db_ok = "fail"
    return HealthResp(status="ok", db=db_ok, rag="keyword", version=VERSION)

# ---------- Auth ----------
@app.post("/api/auth/register", response_model=TokenResp)
def register(payload: RegisterReq, db: Session = Depends(get_db)):
    org = (payload.tenant or "public").strip() or "public"
    ensure_tenant(db, org)

    existing = db.execute(select(User).where(User.org_slug == org, User.email == payload.email.lower())).scalar_one_or_none()
    if existing:
        raise HTTPException(status_code=409, detail="Email já cadastrado.")
    salt, pw_hash = hash_password(payload.password)

    admin_key, admin_emails = admin_settings()
    role = "admin" if payload.email.lower() in admin_emails else "user"

    u = User(
        id=new_id(),
        org_slug=org,
        role=role,
        email=payload.email.lower(),
        name=payload.name.strip(),
        salt=salt,
        pw_hash=pw_hash,
        created_at=_ms(),
    )
    db.add(u)
    db.commit()

    token = encode_token({
        "sub": u.id,
        "tenant": org,
        "org": org,
        "email": u.email,
        "name": u.name,
        "role": u.role,
    })
    return TokenResp(access_token=token, user=UserOut(id=u.id, email=u.email, name=u.name, role=u.role))

@app.post("/api/auth/login", response_model=TokenResp)
def login(payload: LoginReq, db: Session = Depends(get_db)):
    org = (payload.tenant or "public").strip() or "public"
    u = db.execute(select(User).where(User.org_slug == org, User.email == payload.email.lower())).scalar_one_or_none()
    if not u or not verify_password(payload.password, u.salt, u.pw_hash):
        raise HTTPException(status_code=401, detail="Credenciais inválidas.")
    token = encode_token({
        "sub": u.id,
        "tenant": org,
        "org": org,
        "email": u.email,
        "name": u.name,
        "role": u.role,
    })
    return TokenResp(access_token=token, user=UserOut(id=u.id, email=u.email, name=u.name, role=u.role))

@app.get("/api/me", response_model=UserOut)
def me(user: User = Depends(get_current_user)):
    return UserOut(id=user.id, email=user.email, name=user.name, role=user.role)

# ---------- Threads ----------
@app.post("/api/threads", response_model=ThreadOut)
def create_thread(payload: ThreadCreateReq, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    t = Thread(id=new_id(), org_slug=user.org_slug, user_id=user.id, title=payload.title.strip() or "Nova conversa", created_at=_ms())
    db.add(t)
    db.commit()
    return ThreadOut(id=t.id, title=t.title, created_at=t.created_at)

@app.get("/api/threads", response_model=List[ThreadOut])
def list_threads(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    rows = db.execute(
        select(Thread).where(Thread.org_slug == user.org_slug, Thread.user_id == user.id).order_by(desc(Thread.created_at))
    ).scalars().all()
    return [ThreadOut(id=r.id, title=r.title, created_at=r.created_at) for r in rows]

# ---------- Messages ----------
@app.post("/api/messages", response_model=MessageOut)
def create_message(payload: MessageCreateReq, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    # validate thread ownership
    t = db.get(Thread, payload.thread_id)
    if not t or t.org_slug != user.org_slug or t.user_id != user.id:
        raise HTTPException(status_code=404, detail="Thread não encontrada.")
    m = Message(id=new_id(), org_slug=user.org_slug, thread_id=t.id, role="user", content=payload.content, created_at=_ms())
    db.add(m)
    db.commit()
    return MessageOut(id=m.id, role=m.role, content=m.content, created_at=m.created_at)

@app.get("/api/messages", response_model=List[MessageOut])
def list_messages(thread_id: str, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    t = db.get(Thread, thread_id)
    if not t or t.org_slug != user.org_slug or t.user_id != user.id:
        raise HTTPException(status_code=404, detail="Thread não encontrada.")
    rows = db.execute(
        select(Message).where(Message.org_slug == user.org_slug, Message.thread_id == thread_id).order_by(Message.created_at)
    ).scalars().all()
    return [MessageOut(id=r.id, role=r.role, content=r.content, created_at=r.created_at) for r in rows]

@app.get("/api/threads/{thread_id}/messages", response_model=List[MessageOut])
def list_messages_compat(thread_id: str, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return list_messages(thread_id=thread_id, user=user, db=db)

# ---------- Chat (non-stream) ----------
@app.post("/api/chat", response_model=ChatResp)
def chat(payload: ChatReq, request: Request, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    started = _ms()
    request_id = request.headers.get("X-Request-Id") or new_id()

    # Ensure thread
    thread_id = payload.thread_id
    if thread_id:
        t = db.get(Thread, thread_id)
        if not t or t.org_slug != user.org_slug or t.user_id != user.id:
            raise HTTPException(status_code=404, detail="Thread não encontrada.")
    else:
        t = Thread(id=new_id(), org_slug=user.org_slug, user_id=user.id, title="Nova conversa", created_at=_ms())
        db.add(t)
        db.commit()
        thread_id = t.id

    # store user message
    um = Message(id=new_id(), org_slug=user.org_slug, thread_id=thread_id, role="user", content=payload.message, created_at=_ms())
    db.add(um)
    db.commit()

    # retrieve context
    citations = keyword_retrieve(db, user.org_slug, payload.message, top_k=payload.top_k)
    context = "\n\n".join([c["text"] for c in citations[: min(len(citations), 6)] if c.get("text")])

    # LLM optional
    answer = ""
    openai_key = _env("OPENAI_API_KEY","")
    if openai_key:
        try:
            from openai import OpenAI
            client = OpenAI(api_key=openai_key)
            model = _env("OPENAI_MODEL", "gpt-4o-mini")
            system = "Você é o Orkio. Responda usando o contexto fornecido. Se não houver contexto suficiente, diga o que falta."
            user_prompt = f"PERGUNTA:\n{payload.message}\n\nCONTEXTO:\n{context}" if context else f"PERGUNTA:\n{payload.message}\n\n(sem contexto de documentos)"
            resp = client.chat.completions.create(
                model=model,
                messages=[
                    {"role":"system","content":system},
                    {"role":"user","content":user_prompt},
                ],
                temperature=0.2,
            )
            answer = resp.choices[0].message.content or ""
        except Exception as e:
            answer = f"(LLM indisponível) Pergunta registrada. Contexto encontrado: {len(citations)} trechos."
    else:
        if citations:
            answer = "Encontrei estes trechos relevantes nos documentos (keyword fallback). Configure OPENAI_API_KEY para respostas mais elaboradas."
        else:
            answer = "Não encontrei trechos relevantes nos documentos. Faça upload de um arquivo com texto extraível (DOCX/TXT/MD ou PDF com texto)."

    # store assistant message
    am = Message(id=new_id(), org_slug=user.org_slug, thread_id=thread_id, role="assistant", content=answer, created_at=_ms())
    db.add(am)
    db.commit()

    audit(db, user.org_slug, user.id, "chat", path="/api/chat", status_code=200, latency_ms=_ms()-started, meta={"citations": len(citations)}, request_id=request_id)
    # Provide compact citations
    out_citations = [
        {"file_id": c["file_id"], "chunk_id": c["chunk_id"], "chunk_index": c["chunk_index"], "score": c["score"]}
        for c in citations
    ]
    return ChatResp(answer=answer, citations=out_citations, thread_id=thread_id)

# ---------- Files upload + ingestion ----------
@app.post("/api/files/upload", response_model=UploadResp)
async def upload_file(
    request: Request,
    file: UploadFile = File(...),
    thread_id: Optional[str] = Form(default=None),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    started = _ms()
    request_id = request.headers.get("X-Request-Id") or new_id()
    filename = file.filename or "arquivo"
    content = await file.read()
    size = len(content)
    mime = (file.content_type or "").strip() or None

    # store file bytes
    fid = new_id()
    frow = DbFile(
        id=fid,
        org_slug=user.org_slug,
        user_id=user.id,
        thread_id=thread_id,
        filename=filename,
        mime_type=mime,
        size_bytes=size,
        content=content,
        created_at=_ms(),
    )
    db.add(frow)
    db.commit()

    # extract + persist text (never breaks core)
    extracted = ""
    extracted_chars = 0
    try:
        extracted = extract_text_from_bytes(filename, content)
        extracted_chars = len(extracted or "")
        db.add(FileText(file_id=fid, org_slug=user.org_slug, text=extracted or "", extracted_chars=extracted_chars, created_at=_ms()))
        db.commit()

        # chunk + persist chunks
        chunk_chars = _env_int("RAG_CHUNK_CHARS", 1200)
        overlap = _env_int("RAG_CHUNK_OVERLAP", 200)
        chunks = chunk_text(extracted or "", chunk_chars, overlap)
        for idx, ch in enumerate(chunks):
            db.add(FileChunk(id=new_id(), org_slug=user.org_slug, file_id=fid, chunk_index=idx, content=ch, created_at=_ms()))
        db.commit()
    except Exception as e:
        try:
            db.rollback()
        except Exception:
            pass
        audit(db, user.org_slug, user.id, "ingest_failed", path="/api/files/upload", status_code=200, latency_ms=_ms()-started, meta={"file_id": fid, "error": str(e)}, request_id=request_id)
        return UploadResp(file_id=fid, filename=filename, status="stored", extracted_chars=0)

    audit(db, user.org_slug, user.id, "ingest_ok", path="/api/files/upload", status_code=200, latency_ms=_ms()-started, meta={"file_id": fid, "extracted_chars": extracted_chars}, request_id=request_id)
    return UploadResp(file_id=fid, filename=filename, status="stored", extracted_chars=extracted_chars)

# ---------- Admin ----------
class AdminOverview(BaseModel):
    tenants: int
    users: int
    threads: int
    messages: int
    files: int

@app.get("/api/admin/overview", response_model=AdminOverview)
def admin_overview(
    x_admin_key: Optional[str] = Header(default=None, alias="X-Admin-Key"),
    user: Optional[User] = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    require_admin(user, x_admin_key)
    tenants = db.execute(select(func.count()).select_from(Tenant)).scalar_one()
    users = db.execute(select(func.count()).select_from(User)).scalar_one()
    threads = db.execute(select(func.count()).select_from(Thread)).scalar_one()
    messages = db.execute(select(func.count()).select_from(Message)).scalar_one()
    files = db.execute(select(func.count()).select_from(DbFile)).scalar_one()
    return AdminOverview(tenants=tenants, users=users, threads=threads, messages=messages, files=files)

@app.get("/api/admin/users")
def admin_users(
    x_admin_key: Optional[str] = Header(default=None, alias="X-Admin-Key"),
    user: Optional[User] = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    require_admin(user, x_admin_key)
    rows = db.execute(select(User).order_by(desc(User.created_at))).scalars().all()
    return [{"id": r.id, "tenant": r.org_slug, "email": r.email, "name": r.name, "role": r.role, "created_at": r.created_at} for r in rows]

@app.get("/api/admin/tenants")
def admin_tenants(
    x_admin_key: Optional[str] = Header(default=None, alias="X-Admin-Key"),
    user: Optional[User] = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    require_admin(user, x_admin_key)
    rows = db.execute(select(Tenant).order_by(Tenant.slug)).scalars().all()
    return [{"slug": r.slug, "name": r.name, "created_at": r.created_at} for r in rows]

@app.get("/api/admin/audit")
def admin_audit(
    limit: int = 100,
    x_admin_key: Optional[str] = Header(default=None, alias="X-Admin-Key"),
    user: Optional[User] = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    require_admin(user, x_admin_key)
    lim = max(1, min(int(limit or 100), 500))
    rows = db.execute(select(AuditLog).order_by(desc(AuditLog.created_at)).limit(lim)).scalars().all()
    out = []
    for r in rows:
        try:
            meta = json.loads(r.meta or "{}")
        except Exception:
            meta = {}
        out.append({
            "id": r.id,
            "tenant": r.org_slug,
            "user_id": r.user_id,
            "action": r.action,
            "meta": meta,
            "request_id": r.request_id,
            "path": r.path,
            "status_code": r.status_code,
            "latency_ms": r.latency_ms,
            "created_at": r.created_at,
        })
    return out

# ---------- Optional streaming (disabled by default) ----------
@app.post("/api/chat/stream")
def chat_stream_disabled():
    if _env_int("ENABLE_STREAMING", 0) != 1:
        raise HTTPException(status_code=404, detail="Streaming desativado.")
    raise HTTPException(status_code=501, detail="Streaming não implementado no baseline.")
