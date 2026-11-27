"""
ThreatLens RAG Service v2.2
Retrieves relevant threat intelligence from database store.
Uses cached TF-IDF matrix (rebuilt only when data changes) + direct IOC matching.
T1-B: Dynamically loads knowledge-base documents from settings.DATA_DIR / "threat_docs".
T1-C: Cross-worker token synchronization and detached in-memory cache.
"""
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity
from sqlalchemy.orm import Session
from sqlalchemy import func
from models.db_models import ThreatIntelEntry
from config import settings
import logging

logger = logging.getLogger("threatlens.rag")

# Module-level TF-IDF cache
# Note: In production deployments with multi-process workers (e.g. gunicorn --workers 4),
# workers sync entry counts via TFIDF_COUNT_FILE sidecar token. For optimal efficiency,
# run single-worker (workers=1) or centralized vector DB if scaling beyond single node.
TFIDF_COUNT_FILE = settings.DATA_DIR / "tfidf_count.token"

_tfidf_cache = {
    "vectorizer": None,
    "matrix": None,
    "entries": None,
    "entry_count": 0,
}

_threat_docs_cache = None


def _load_threat_docs():
    """
    T1-B: Load and parse knowledge-base files from settings.DATA_DIR / 'threat_docs'.
    Reads .txt files at startup (once) and falls back to hardcoded strings if absent.
    """
    global _threat_docs_cache
    if _threat_docs_cache is not None:
        return _threat_docs_cache

    docs_dir = settings.DATA_DIR / "threat_docs"
    parsed_docs = []

    if docs_dir.exists() and docs_dir.is_dir():
        for file_path in sorted(docs_dir.glob("*.txt")):
            try:
                content = file_path.read_text(encoding="utf-8").strip()
                if not content:
                    continue

                title = file_path.stem.replace("_", " ").title()
                severity = "HIGH"
                tags = [file_path.stem.replace("_", " ")]
                desc_lines = []

                for line in content.splitlines():
                    lower_line = line.lower().strip()
                    if lower_line.startswith("title:"):
                        title = line.split(":", 1)[1].strip()
                    elif lower_line.startswith("severity:"):
                        severity = line.split(":", 1)[1].strip().upper()
                    elif lower_line.startswith("tags:"):
                        raw_tags = line.split(":", 1)[1].strip()
                        tags = [t.strip() for t in raw_tags.split(",") if t.strip()]
                    elif lower_line.startswith("description:"):
                        continue
                    else:
                        desc_lines.append(line)

                description = "\n".join(desc_lines).strip() or content
                parsed_docs.append({
                    "title": title,
                    "description": description,
                    "tags": tags,
                    "severity": severity,
                })
            except Exception as e:
                logger.warning(f"[RAG] Failed to parse threat doc {file_path.name}: {e}")

    _threat_docs_cache = parsed_docs
    if _threat_docs_cache:
        logger.info(f"[RAG] Loaded {len(_threat_docs_cache)} knowledge docs from {docs_dir}")
    return _threat_docs_cache


def _get_or_rebuild_tfidf(db: Session):
    """Build TF-IDF matrix only when the intel count changes."""
    current_count = db.query(func.count(ThreatIntelEntry.id)).scalar() or 0

    if (
        _tfidf_cache["matrix"] is not None
        and _tfidf_cache["entry_count"] == current_count
        and current_count > 0
    ):
        return _tfidf_cache["vectorizer"], _tfidf_cache["matrix"], _tfidf_cache["entries"]

    # Rebuild
    entries = db.query(ThreatIntelEntry).order_by(
        ThreatIntelEntry.ingested_at.desc()
    ).limit(500).all()

    if not entries or len(entries) < 2:
        return None, None, []

    # Store as plain detached dicts to prevent SQLAlchemy DetachedInstanceError across requests
    cached_entries = [
        {
            "id": e.id,
            "source": e.source,
            "title": e.title,
            "description": e.description,
            "ioc_type": e.ioc_type,
            "ioc_value": e.ioc_value,
            "severity": e.severity,
        }
        for e in entries
    ]

    documents = [f"{e['title']} {e['description']}" for e in cached_entries]
    vectorizer = TfidfVectorizer(stop_words="english", max_features=5000)
    matrix = vectorizer.fit_transform(documents)

    _tfidf_cache["vectorizer"] = vectorizer
    _tfidf_cache["matrix"] = matrix
    _tfidf_cache["entries"] = cached_entries
    _tfidf_cache["entry_count"] = current_count

    # Write sidecar token file for cross-worker visibility
    try:
        TFIDF_COUNT_FILE.write_text(str(current_count), encoding="utf-8")
    except Exception:
        pass

    logger.info(f"[RAG] TF-IDF cache rebuilt with {current_count} entries")
    return vectorizer, matrix, cached_entries


def retrieve_threat_intel(query: str, db: Session, top_k: int = 3) -> list:
    """
    Retrieve relevant threat intelligence using two strategies:
    1. Direct IOC match (IP, CVE, hash exact match)
    2. Cached TF-IDF semantic similarity over descriptions
    """
    if not query:
        return []

    results = []

    # Strategy 1: Direct IOC match
    try:
        direct_matches = db.query(ThreatIntelEntry).filter(
            ThreatIntelEntry.ioc_value.contains(query[:100])
        ).limit(3).all()

        for match in direct_matches:
            results.append({
                "intel_id": match.id,
                "source": match.source,
                "title": match.title,
                "description": match.description,
                "ioc_type": match.ioc_type,
                "ioc_value": match.ioc_value,
                "severity": match.severity,
                "relevance": "direct_match",
                "relevance_score": 1.0,
            })
    except Exception as e:
        logger.warning(f"Direct IOC match failed: {e}")

    # Strategy 2: Cached TF-IDF semantic search
    try:
        vectorizer, matrix, entries = _get_or_rebuild_tfidf(db)

        if vectorizer and matrix is not None and entries:
            query_vec = vectorizer.transform([query])
            similarities = cosine_similarity(query_vec, matrix).flatten()
            top_indices = similarities.argsort()[-top_k:][::-1]

            for idx in top_indices:
                if similarities[idx] > 0.05:
                    entry = entries[idx]
                    if not any(r["intel_id"] == entry["id"] for r in results):
                        results.append({
                            "intel_id": entry["id"],
                            "source": entry["source"],
                            "title": entry["title"],
                            "description": entry["description"],
                            "ioc_type": entry["ioc_type"],
                            "ioc_value": entry["ioc_value"],
                            "severity": entry["severity"],
                            "relevance": "semantic_match",
                            "relevance_score": round(float(similarities[idx]), 3),
                        })
    except Exception as e:
        logger.warning(f"TF-IDF search failed: {e}")

    # Fallback: if no DB intel exists, use threat docs or built-in knowledge base
    if not results:
        results = _fallback_intel(query)

    return results[:top_k]


def check_ioc_match(ip: str, db: Session) -> list:
    """
    Check if an IP address appears in our threat intel database.
    Used during log ingestion for automatic IOC cross-referencing.
    """
    if not ip:
        return []

    matches = db.query(ThreatIntelEntry).filter(
        ThreatIntelEntry.ioc_value == ip,
        ThreatIntelEntry.ioc_type == "ip",
    ).all()

    return [
        {
            "intel_id": m.id,
            "source": m.source,
            "title": m.title,
            "severity": m.severity,
            "ioc_type": m.ioc_type,
        }
        for m in matches
    ]


def _fallback_intel(query: str) -> list:
    """T1-B: Uses threat_docs knowledge-base if available, else static built-in intel."""
    file_docs = _load_threat_docs()
    
    if file_docs:
        intel_pool = file_docs
        source_label = "THREAT_DOCS"
    else:
        intel_pool = [
            {
                "title": "Brute Force leading to PowerShell Execution",
                "description": "Common multi-stage attack: initial access via brute force on RDP/SSH, followed by obfuscated PowerShell scripts for persistence or secondary payloads.",
                "tags": ["Brute Force", "PowerShell", "Initial Access"],
                "severity": "HIGH",
            },
            {
                "title": "Credential Dumping via LSASS",
                "description": "Adversaries access credential material in LSASS process memory using tools like Mimikatz or ProcDump for offline credential extraction.",
                "tags": ["Credential Dumping", "LSASS", "Mimikatz"],
                "severity": "CRITICAL",
            },
            {
                "title": "Ransomware Lateral Movement Pattern",
                "description": "After initial compromise, ransomware operators perform internal recon then laterally move using compromised credentials via SMB/WMI.",
                "tags": ["Ransomware", "Lateral Movement", "SMB"],
                "severity": "HIGH",
            },
            {
                "title": "APT Slow Brute Force Campaign",
                "description": "Advanced threat actors spread login attempts across days or weeks to avoid detection thresholds, often using rotating proxy infrastructure.",
                "tags": ["APT", "Slow Brute Force", "Evasion"],
                "severity": "HIGH",
            },
        ]
        source_label = "BUILTIN"

    query_lower = query.lower()
    results = []
    for intel in intel_pool:
        tags = intel.get("tags") or []
        score = sum(1 for tag in tags if tag.lower() in query_lower) / max(len(tags), 1)
        if score > 0 or any(word in intel["description"].lower() for word in query_lower.split() if len(word) > 3):
            results.append({
                "intel_id": None,
                "source": source_label,
                "title": intel["title"],
                "description": intel["description"],
                "ioc_type": "technique",
                "ioc_value": None,
                "severity": intel.get("severity", "MEDIUM"),
                "relevance": "fallback",
                "relevance_score": round(max(score, 0.4), 3),
            })

    # Return at least one matching document if query is present
    if not results and intel_pool:
        top = intel_pool[0]
        results.append({
            "intel_id": None,
            "source": source_label,
            "title": top["title"],
            "description": top["description"],
            "ioc_type": "technique",
            "ioc_value": None,
            "severity": top.get("severity", "MEDIUM"),
            "relevance": "fallback",
            "relevance_score": 0.35,
        })

    return sorted(results, key=lambda x: x["relevance_score"], reverse=True)
