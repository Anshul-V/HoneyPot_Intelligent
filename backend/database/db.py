"""
Database Interface - High-level database operations
"""

from database.models import Session, Log, Event, SessionLocal, init_db
from typing import List, Dict, Optional
from datetime import datetime

class DatabaseManager:
    """Manager for database operations."""
    
    def __init__(self):
        """Initialize database."""
        init_db()
    
    def add_log(self, log_data: Dict) -> Log:
        """Add a log entry."""
        db = SessionLocal()
        try:
            log = Log(**log_data)
            db.add(log)
            db.commit()
            return log
        finally:
            db.close()
    
    def add_session(self, session_data: Dict) -> Session:
        """Add a session."""
        db = SessionLocal()
        try:
            session = Session(**session_data)
            db.add(session)
            db.commit()
            return session
        finally:
            db.close()
    
    def add_event(self, event_data: Dict) -> Event:
        """Add an event row."""
        db = SessionLocal()
        try:
            event = Event(**event_data)
            db.add(event)
            db.commit()
            return event
        finally:
            db.close()
    
    def clear_all(self) -> None:
        """Clear all tables from the database."""
        db = SessionLocal()
        try:
            db.query(Event).delete()
            db.query(Log).delete()
            db.query(Session).delete()
            db.commit()
        finally:
            db.close()
    
    def get_all_logs(self) -> List[Log]:
        """Get all logs."""
        db = SessionLocal()
        try:
            return db.query(Log).all()
        finally:
            db.close()
    
    def get_all_sessions(self) -> List[Session]:
        """Get all sessions."""
        db = SessionLocal()
        try:
            return db.query(Session).all()
        finally:
            db.close()
    
    def get_all_events(self) -> List[Event]:
        """Get all events."""
        db = SessionLocal()
        try:
            return db.query(Event).all()
        finally:
            db.close()
    
    def get_session(self, session_id: str) -> Optional[Session]:
        """Get a specific session."""
        db = SessionLocal()
        try:
            return db.query(Session).filter(Session.session_id == session_id).first()
        finally:
            db.close()
    
    def get_all_logs(self) -> List[Log]:
        """Get all logs"""
        db = SessionLocal()
        try:
            return db.query(Log).all()
        finally:
            db.close()
    
    def get_all_sessions(self) -> List[Session]:
        """Get all sessions"""
        db = SessionLocal()
        try:
            return db.query(Session).all()
        finally:
            db.close()
    
    def get_session(self, session_id: str) -> Optional[Session]:
        """Get a specific session"""
        db = SessionLocal()
        try:
            return db.query(Session).filter(Session.session_id == session_id).first()
        finally:
            db.close()
    
    def get_logs_by_ip(self, ip: str) -> List[Log]:
        """Get all logs from a specific IP"""
        db = SessionLocal()
        try:
            return db.query(Log).filter(Log.src_ip == ip).all()
        finally:
            db.close()
    
    def get_session_count(self) -> int:
        """Get total session count"""
        db = SessionLocal()
        try:
            return db.query(Session).count()
        finally:
            db.close()
    
    def get_log_count(self) -> int:
        """Get total log count"""
        db = SessionLocal()
        try:
            return db.query(Log).count()
        finally:
            db.close()
    
    def get_high_risk_sessions(self, threshold: float = 30) -> List[Session]:
        """Get sessions with risk score above threshold"""
        db = SessionLocal()
        try:
            return db.query(Session).filter(Session.risk_score >= threshold).all()
        finally:
            db.close()
