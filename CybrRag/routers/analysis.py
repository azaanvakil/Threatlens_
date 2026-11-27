from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, Field
from typing import List, Optional
from sqlalchemy.orm import Session
from datetime import datetime
import logging
import threading
import uuid

from services.parser import parse_log
from services.detector import detect_threat
from services.mitre_service import get_technique_by_id
from services.cve_service import search_cves
from services.ip_intel_service import enrich_ip
from services.risk_engine import calculate_risk
from services.llm_service import generate_soc_summary
from services.rag_service import retrieve_threat_intel, check_ioc_match
from services.alert_service import evaluate_alert_rules
from services.incident_ops import create_or_update_incident
from services.source_health import mark_source_error, record_source_health
from services.limiter import limiter

from models.database import get_db, SessionLocal
from models.db_models import LogEntry, Blocklist, IngestionJob

logger = logging.getLogger("threatlens.analysis")

router = APIRouter()


class LogInput(BaseModel):
    # T1-J: Add raw_log max length guard
    log: str = Field(..., max_length=10000)


class BulkLogInput(BaseModel):
    logs: List[str]


# ========================
#  Single Log Analysis
# ========================
@router.post("/analyze")
@limiter.limit("30/minute")
def analyze_log(request: Request, data: LogInput, db: Session = Depends(get_db)):
    parsed = parse_log(data.log)
    detection = detect_threat(parsed, db=db)

    source_ip = parsed.get("source_ip")

    # Blocklist Check
    blocklist_hit = False
    if source_ip:
        blocked = db.query(Blocklist).filter(Blocklist.ip_address == source_ip).first()
        if blocked:
            blocklist_hit = True

    # IOC Cross-Check
    ioc_matches = []
    if source_ip:
        ioc_matches = check_ioc_match(source_ip, db)
        if ioc_matches and not detection.get("threat_detected"):
            detection["threat_detected"] = f"Known Threat Intel IOC: {ioc_matches[0]['source']}"
            detection["confidence"] = 0.85
            detection["mitre_candidate"] = None
            detection["current_stage"] = "Initial Access"

    mitre_details = None
    cve_results = None
    ip_intel = None

    # MITRE + CVE
    if detection.get("mitre_candidate"):
        mitre_details = get_technique_by_id(detection["mitre_candidate"])
        if mitre_details:
            cve_results = search_cves(mitre_details["name"])

    # IP Enrichment
    if source_ip:
        ip_intel = enrich_ip(source_ip)

    # Threat Intel Retrieval (RAG)
    threat_intel = []
    if detection.get("threat_detected"):
        threat_intel = retrieve_threat_intel(detection["threat_detected"], db=db, top_k=3)

    # Enhanced Risk Engine
    risk = calculate_risk(
        detection, cve_results, ip_intel,
        db=db, source_ip=source_ip,
        threat_intel_matches=ioc_matches or threat_intel,
    )

    # Severity override
    if detection.get("severity_override"):
        risk["risk_level"] = detection["severity_override"]
        risk["risk_score"] = max(risk["risk_score"], 90)
        risk["risk_factors"].append(f"Severity override: {detection['severity_override']}")

    # Blocklist override
    if blocklist_hit:
        risk["risk_level"] = "CRITICAL"
        risk["risk_score"] = max(risk["risk_score"], 95)
        risk["risk_factors"].append("IP is on active BLOCKLIST")

    # IOC match override
    if ioc_matches:
        if risk["risk_level"] not in ("CRITICAL",):
            risk["risk_level"] = "HIGH"
            risk["risk_score"] = max(risk["risk_score"], 75)

    soc_summary = generate_soc_summary(
        parsed, detection, mitre_details, cve_results, ip_intel, risk, threat_intel
    )

    # Persist Log
    log_entry = LogEntry(
        source_ip=source_ip,
        event_id=parsed.get("event_id"),
        user=parsed.get("user"),
        status=parsed.get("status"),
        log_type=parsed.get("log_type"),
        raw_log=data.log,
    )
    db.add(log_entry)
    db.flush()

    record_source_health(
        db,
        "manual_analysis",
        event_timestamp=log_entry.timestamp,
        ingested=1,
    )

    # Persist Incident
    incident_id = None
    incident_deduplicated = False
    incident_reopened = False
    if detection.get("threat_detected"):
        campaign = detection.get("campaign")
        incident, created, reopened = create_or_update_incident(
            db,
            source="manual_analysis",
            detection=detection,
            risk=risk,
            source_ip=source_ip,
            parsed=parsed,
            raw_log=data.log,
            log_id=log_entry.id,
            event_timestamp=log_entry.timestamp,
            ioc_matches=ioc_matches,
            blocklist_hit=blocklist_hit,
            campaign_id=campaign.get("campaign_id") if campaign else None,
            summary_extra={
                "analysis_mode": "single_log",
                "llm_summary": soc_summary,
                "blocklist_hit": blocklist_hit,
                "ioc_matches": len(ioc_matches),
            },
        )
        if incident:
            incident_id = incident.id
            incident_deduplicated = not created
            incident_reopened = reopened
            if created:
                evaluate_alert_rules(db, incident)
                record_source_health(
                    db,
                    "manual_analysis",
                    event_timestamp=log_entry.timestamp,
                    incidents_created=1,
                )

    db.commit()

    return {
        "log_id": log_entry.id,
        "incident_id": incident_id,
        "parsed_log": parsed,
        "detection_result": detection,
        "blocklist_hit": blocklist_hit,
        "ioc_matches": ioc_matches,
        "mitre_details": mitre_details,
        "related_cves": cve_results,
        "ip_intelligence": ip_intel,
        "risk_assessment": risk,
        "threat_intelligence_rag": threat_intel,
        "soc_summary": soc_summary,
        "incident_deduplicated": incident_deduplicated,
        "incident_reopened": incident_reopened,
    }


# ========================
#  Bulk Ingestion (Async)
# ========================
def _process_bulk_logs(job_id: str, logs: List[str]):
    """Background worker that processes logs in batches using its own DB session (T1-C)."""
    db = SessionLocal()
    try:
        job = db.query(IngestionJob).filter(IngestionJob.job_id == job_id).first()
        BATCH_SIZE = 50
        for i in range(0, len(logs), BATCH_SIZE):
            batch = logs[i:i + BATCH_SIZE]
            for raw_log in batch:
                try:
                    # Guard max length per log
                    raw_log = raw_log[:10000]
                    parsed = parse_log(raw_log)
                    detection = detect_threat(parsed, db=db)
                    source_ip = parsed.get("source_ip")

                    blocklist_hit = False
                    if source_ip:
                        blocked = db.query(Blocklist).filter(Blocklist.ip_address == source_ip).first()
                        if blocked:
                            blocklist_hit = True
                            if job:
                                job.blocklist_hits = (job.blocklist_hits or 0) + 1

                    ioc_matches = []
                    if source_ip:
                        ioc_matches = check_ioc_match(source_ip, db)
                        if ioc_matches:
                            if job:
                                job.ioc_hits = (job.ioc_hits or 0) + 1
                            if not detection.get("threat_detected"):
                                detection["threat_detected"] = f"Known IOC: {ioc_matches[0]['source']}"
                                detection["confidence"] = 0.85
                                detection["current_stage"] = "Initial Access"

                    risk = calculate_risk(detection, None, None, db=db, source_ip=source_ip, threat_intel_matches=ioc_matches)

                    if detection.get("severity_override"):
                        risk["risk_level"] = detection["severity_override"]
                        risk["risk_score"] = max(risk["risk_score"], 90)
                    if blocklist_hit:
                        risk["risk_level"] = "CRITICAL"
                        risk["risk_score"] = max(risk["risk_score"], 95)

                    log_entry = LogEntry(
                        source_ip=source_ip, event_id=parsed.get("event_id"),
                        user=parsed.get("user"), status=parsed.get("status"),
                        log_type=parsed.get("log_type"), raw_log=raw_log,
                    )
                    db.add(log_entry)
                    db.flush()
                    record_source_health(
                        db,
                        "bulk_ingest",
                        event_timestamp=log_entry.timestamp,
                        ingested=1,
                    )

                    if detection.get("threat_detected"):
                        campaign = detection.get("campaign")
                        incident, created, _ = create_or_update_incident(
                            db,
                            source="bulk_ingest",
                            detection=detection,
                            risk=risk,
                            source_ip=source_ip,
                            parsed=parsed,
                            raw_log=raw_log,
                            log_id=log_entry.id,
                            event_timestamp=log_entry.timestamp,
                            ioc_matches=ioc_matches,
                            blocklist_hit=blocklist_hit,
                            campaign_id=campaign.get("campaign_id") if campaign else None,
                            summary_extra={
                                "blocklist_hit": blocklist_hit,
                                "ioc_matches": len(ioc_matches),
                                "job_id": job_id,
                            },
                        )
                        if incident and created:
                            evaluate_alert_rules(db, incident)
                            if job:
                                job.incidents_created = (job.incidents_created or 0) + 1
                            record_source_health(
                                db,
                                "bulk_ingest",
                                event_timestamp=log_entry.timestamp,
                                incidents_created=1,
                            )

                    if job:
                        job.logs_processed = (job.logs_processed or 0) + 1
                except Exception as e:
                    if job:
                        job.errors = (job.errors or 0) + 1
                    mark_source_error(db, "bulk_ingest", str(e))
                    record_source_health(db, "bulk_ingest", parse_failures=1)
                    logger.warning(f"[Bulk] Error processing log: {e}")

            # Commit after each batch
            db.commit()

        if job:
            job.status = "completed"
            job.completed_at = datetime.utcnow()
            db.commit()
            logger.info(f"[Bulk] Job {job_id} completed: {job.logs_processed}/{job.total_logs} logs")
    except Exception as e:
        logger.error(f"[Bulk] Job {job_id} failed: {e}")
        db.rollback()
        try:
            job = db.query(IngestionJob).filter(IngestionJob.job_id == job_id).first()
            if job:
                job.status = "failed"
                job.error_message = str(e)
                job.completed_at = datetime.utcnow()
                db.commit()
        except Exception:
            pass
    finally:
        db.close()


@router.post("/ingest")
def bulk_ingest(data: BulkLogInput, db: Session = Depends(get_db)):
    """
    Async bulk ingestion: returns immediately with a job_id.
    Persists job state to database to survive server restarts (T1-C).
    Logs are processed in a background thread in batches of 50.
    Check progress via GET /ingest/status/{job_id}.
    """
    job_id = str(uuid.uuid4())[:8]
    safe_logs = [log[:10000] for log in data.logs]

    job = IngestionJob(
        job_id=job_id,
        status="processing",
        total_logs=len(safe_logs),
        logs_processed=0,
        incidents_created=0,
        blocklist_hits=0,
        ioc_hits=0,
        errors=0,
        started_at=datetime.utcnow(),
        completed_at=None,
    )
    db.add(job)
    db.commit()

    # Fire background worker
    thread = threading.Thread(target=_process_bulk_logs, args=(job_id, safe_logs), daemon=True)
    thread.start()

    return {
        "status": "accepted",
        "job_id": job_id,
        "total_logs": len(safe_logs),
        "message": f"Processing {len(safe_logs)} logs in background. Check GET /api/v1/analysis/ingest/status/{job_id}",
    }


@router.get("/ingest/status/{job_id}")
def get_ingestion_status(job_id: str, db: Session = Depends(get_db)):
    """Check the status of a bulk ingestion job from the database."""
    job = db.query(IngestionJob).filter(IngestionJob.job_id == job_id).first()
    if not job:
        return {"error": f"Job '{job_id}' not found"}
    return {
        "job_id": job.job_id,
        "status": job.status,
        "total_logs": job.total_logs,
        "logs_processed": job.logs_processed,
        "incidents_created": job.incidents_created,
        "blocklist_hits": job.blocklist_hits,
        "ioc_hits": job.ioc_hits,
        "errors": job.errors,
        "started_at": job.started_at.isoformat() if job.started_at else None,
        "completed_at": job.completed_at.isoformat() if job.completed_at else None,
        "error_message": job.error_message,
    }
