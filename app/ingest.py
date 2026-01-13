from __future__ import annotations

import os
import re
import io
from typing import List, Tuple

from pypdf import PdfReader
from docx import Document

def normalize_text(text: str) -> str:
    # Collapse whitespace and strip control chars lightly.
    t = text or ""
    t = t.replace("\x00", " ")
    t = re.sub(r"[ \t]+", " ", t)
    t = re.sub(r"\r\n?", "\n", t)
    t = re.sub(r"\n{3,}", "\n\n", t)
    return t.strip()

def extract_text_from_bytes(filename: str, content: bytes) -> str:
    name = (filename or "").lower()
    if name.endswith(".pdf"):
        try:
            reader = PdfReader(io.BytesIO(content))
            parts = []
            for page in reader.pages:
                try:
                    parts.append(page.extract_text() or "")
                except Exception:
                    parts.append("")
            return normalize_text("\n".join(parts))
        except Exception:
            return ""
    if name.endswith(".docx"):
        try:
            doc = Document(io.BytesIO(content))
            return normalize_text("\n".join([p.text for p in doc.paragraphs]))
        except Exception:
            return ""
    # txt/md/unknown -> utf-8 best effort
    try:
        return normalize_text(content.decode("utf-8", errors="ignore"))
    except Exception:
        return ""

def chunk_text(text: str, chunk_chars: int = 1200, overlap: int = 200) -> List[str]:
    t = (text or "").strip()
    if not t:
        return []
    if chunk_chars <= 0:
        return [t]
    overlap = max(0, min(overlap, chunk_chars - 1)) if chunk_chars > 1 else 0
    out: List[str] = []
    i = 0
    n = len(t)
    while i < n:
        j = min(n, i + chunk_chars)
        chunk = t[i:j].strip()
        if chunk:
            out.append(chunk)
        if j >= n:
            break
        i = max(0, j - overlap)
    return out

_word_re = re.compile(r"[A-Za-zÀ-ÖØ-öø-ÿ0-9_]+")

def query_terms(q: str) -> List[str]:
    terms = [m.group(0).lower() for m in _word_re.finditer(q or "")]
    # remove very short terms
    return [t for t in terms if len(t) >= 3]
