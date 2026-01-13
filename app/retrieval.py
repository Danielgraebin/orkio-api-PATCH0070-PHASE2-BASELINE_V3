from __future__ import annotations

from typing import List, Dict, Any, Tuple
from sqlalchemy.orm import Session
from sqlalchemy import select, desc

from .models import FileChunk
from .ingest import query_terms

def keyword_retrieve(db: Session, org_slug: str, query: str, top_k: int = 6, max_scan: int = 2000) -> List[Dict[str, Any]]:
    terms = query_terms(query)
    if not terms:
        return []
    # Scan recent chunks (bounded)
    rows = db.execute(
        select(FileChunk).where(FileChunk.org_slug == org_slug).order_by(desc(FileChunk.created_at)).limit(max_scan)
    ).scalars().all()

    scored: List[Tuple[int, FileChunk]] = []
    for ch in rows:
        text = (ch.content or "").lower()
        score = 0
        for t in terms:
            # count occurrences (cheap)
            if t in text:
                score += text.count(t)
        if score > 0:
            scored.append((score, ch))
    scored.sort(key=lambda x: x[0], reverse=True)
    results: List[Dict[str, Any]] = []
    for score, ch in scored[:max_k(top_k)]:
        results.append({
            "file_id": ch.file_id,
            "chunk_id": ch.id,
            "chunk_index": ch.chunk_index,
            "score": score,
            "text": ch.content,
        })
    return results

def max_k(k: int) -> int:
    try:
        k = int(k)
    except Exception:
        k = 6
    return max(0, min(k, 20))
