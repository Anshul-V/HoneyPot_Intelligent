"""Blacklist response module for automated SOC behavior."""

from datetime import datetime
from database.models import Blacklist, SessionLocal


def block_ip(ip: str, reason: str, risk_score: float):
    """Block an IP address and store the response metadata."""
    db = SessionLocal()
    try:
        entry = db.query(Blacklist).filter(Blacklist.ip == ip).first()
        if entry:
            entry.reason = reason
            entry.risk_score = risk_score
            entry.timestamp = datetime.utcnow()
        else:
            entry = Blacklist(
                ip=ip,
                reason=reason,
                risk_score=risk_score,
                timestamp=datetime.utcnow()
            )
            db.add(entry)
        db.commit()
        return entry
    finally:
        db.close()


def is_blocked(ip: str) -> bool:
    """Check whether an IP address is currently blocked."""
    db = SessionLocal()
    try:
        return db.query(Blacklist).filter(Blacklist.ip == ip).first() is not None
    finally:
        db.close()


def get_blacklisted_ips():
    """Return the list of blocked IP addresses."""
    db = SessionLocal()
    try:
        return db.query(Blacklist).order_by(Blacklist.timestamp.desc()).all()
    finally:
        db.close()
