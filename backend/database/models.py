"""
Database Module - SQLAlchemy models for storing honeypot data
"""

from sqlalchemy import create_engine, Column, Integer, String, DateTime, Float, Text, Boolean, ForeignKey
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker, relationship
from config import DATABASE_URL
from datetime import datetime

Base = declarative_base()

class Log(Base):
    """Stores raw log entries with classification and scoring metadata."""
    __tablename__ = 'logs'
    
    id = Column(Integer, primary_key=True)
    timestamp = Column(DateTime, default=datetime.utcnow)
    src_ip = Column(String(50), index=True)
    session_id = Column(String(50), ForeignKey('sessions.session_id'), index=True)
    eventid = Column(String(100), index=True)
    command = Column(Text)
    output = Column(Text)
    attack_type = Column(String(50), index=True)
    mitre_technique = Column(String(10), index=True)  # MITRE ATT&CK technique ID
    event_risk_score = Column(Integer, default=0)
    username = Column(String(100))
    success = Column(Boolean)
    
    # Relationship
    session = relationship('Session', back_populates='logs')
    
    def __repr__(self):
        return f"<Log {self.id}: {self.src_ip} - {self.attack_type}>"

class Session(Base):
    """Stores session summaries."""
    __tablename__ = 'sessions'
    
    session_id = Column(String(50), primary_key=True)
    src_ip = Column(String(50), index=True)
    start_time = Column(DateTime)
    end_time = Column(DateTime)
    risk_score = Column(Float, default=0)
    risk_level = Column(String(20))  # Low, Medium, High
    event_count = Column(Integer, default=0)
    attack_types = Column(Text)  # JSON string of attack types
    
    # Relationships
    logs = relationship('Log', back_populates='session', cascade='all, delete-orphan')
    events = relationship('Event', back_populates='session', cascade='all, delete-orphan')
    incidents = relationship('Incident', back_populates='session', cascade='all, delete-orphan')
    
    def __repr__(self):
        return f"<Session {self.session_id}: {self.src_ip} - Risk: {self.risk_level}>"

class Event(Base):
    """Stores detailed event data in sequence."""
    __tablename__ = 'events'
    
    id = Column(Integer, primary_key=True)
    session_id = Column(String(50), ForeignKey('sessions.session_id'), index=True)
    event_sequence = Column(Integer, index=True)
    timestamp = Column(DateTime)
    eventid = Column(String(100), index=True)
    command = Column(Text)
    output = Column(Text)
    attack_type = Column(String(50), index=True)
    mitre_technique = Column(String(10), index=True)  # MITRE ATT&CK technique ID
    event_risk_score = Column(Integer, default=0)
    username = Column(String(100))
    success = Column(Boolean)
    
    # Relationship
    session = relationship('Session', back_populates='events')
    
    def __repr__(self):
        return f"<Event {self.id}: {self.eventid} ({self.event_sequence})>"

class Blacklist(Base):
    """Stores blocked attacker IP addresses and response metadata."""
    __tablename__ = 'blacklist'

    id = Column(Integer, primary_key=True)
    ip = Column(String(50), unique=True, index=True)
    reason = Column(Text)
    timestamp = Column(DateTime, default=datetime.utcnow)
    risk_score = Column(Float, default=0.0)

    def __repr__(self):
        return f"<Blacklist {self.ip}: {self.reason} ({self.risk_score})>"

class AttackerProfile(Base):
    """Stores enriched attacker profiles for threat intelligence."""
    __tablename__ = 'attacker_profiles'

    id = Column(Integer, primary_key=True)
    ip = Column(String(50), unique=True, index=True)
    country = Column(String(100), default='Unknown')
    city = Column(String(100), default='Unknown')
    asn = Column(String(100), default='Unknown')
    total_attacks = Column(Integer, default=0)
    risk_level = Column(String(20), default='Low')
    attack_types = Column(Text)
    repeat_offender = Column(Boolean, default=False)

    def __repr__(self):
        return f"<AttackerProfile {self.ip}: {self.risk_level} ({self.total_attacks})>"

class Incident(Base):
    """Stores detected incident summaries for sessions."""
    __tablename__ = 'incidents'

    id = Column(Integer, primary_key=True)
    session_id = Column(String(50), ForeignKey('sessions.session_id'), index=True)
    type = Column(String(120))
    severity = Column(String(50))
    description = Column(Text)

    session = relationship('Session', back_populates='incidents')

    def __repr__(self):
        return f"<Incident {self.id}: {self.type} ({self.severity})>"

# Database engine and session factory
engine = create_engine(DATABASE_URL)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

def init_db():
    """Initialize database tables"""
    Base.metadata.create_all(bind=engine)
    print("Database initialized successfully")

def get_db_session():
    """Get a database session"""
    return SessionLocal()
