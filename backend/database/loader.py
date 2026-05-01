"""
Database loader for importing parsed honeypot logs into SQLite.
"""

import json
import os
import sys
from datetime import datetime
from typing import Dict, List

# Ensure backend root is on path when running loader directly
BACKEND_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
if BACKEND_ROOT not in sys.path:
    sys.path.insert(0, BACKEND_ROOT)

from database.models import Session, Log, Event, SessionLocal, init_db, Blacklist, AttackerProfile, Incident
from parser.log_parser import read_logs, get_clean_logs
from analysis.classifier import classify_logs
from analysis.risk_scoring import score_event, calculate_risk
from analysis.session_tracker import group_by_session
from analysis.attacker_profile import build_attacker_profile_rows
from analysis.behavior_detector import detect_attack_chain
from response.blacklist import block_ip, is_blocked

DATA_FILE = 'data/cowrie.json'


def parse_timestamp(ts: str):
    """Convert ISO timestamp string to datetime."""
    if not ts:
        return None
    try:
        return datetime.fromisoformat(ts.replace('Z', '+00:00'))
    except ValueError:
        try:
            return datetime.strptime(ts, '%Y-%m-%dT%H:%M:%S.%fZ')
        except ValueError:
            return None


def build_session_rows(sessions: Dict[str, Dict]) -> List[Session]:
    """Build SQLAlchemy session rows from grouped session data."""
    rows = []
    for session_id, session_data in sessions.items():
        risk_score, risk_level = calculate_risk(session_data['events'])
        session_row = Session(
            session_id=session_id,
            src_ip=session_data.get('ip', 'unknown'),
            start_time=parse_timestamp(session_data.get('start_time', '')),
            end_time=parse_timestamp(session_data.get('end_time', '')),
            risk_score=risk_score,
            risk_level=risk_level,
            event_count=session_data.get('event_count', 0),
            attack_types=json.dumps(session_data.get('attack_types', []))
        )
        rows.append(session_row)
    return rows


def build_event_rows(sessions: Dict[str, Dict]) -> List[Event]:
    """Build SQLAlchemy event rows from grouped session data."""
    rows = []
    for session_id, session_data in sessions.items():
        journey = sorted(session_data['events'], key=lambda x: x.get('timestamp', ''))
        for idx, event in enumerate(journey, start=1):
            rows.append(Event(
                session_id=session_id,
                event_sequence=idx,
                timestamp=parse_timestamp(event.get('timestamp', '')),
                eventid=event.get('eventid', ''),
                command=event.get('command', ''),
                output=event.get('output', ''),
                attack_type=event.get('attack_type', ''),
                mitre_technique=event.get('mitre_technique', 'T1078'),
                event_risk_score=event.get('event_risk_score', 0),
                username=event.get('username', ''),
                success=event.get('success', False)
            ))
    return rows


def build_log_rows(logs: List[Dict]) -> List[Log]:
    """Build SQLAlchemy log rows from cleaned, classified logs."""
    rows = []
    for log in logs:
        rows.append(Log(
            timestamp=parse_timestamp(log.get('timestamp', '')),
            src_ip=log.get('src_ip', 'unknown'),
            session_id=log.get('session', 'unknown'),
            eventid=log.get('eventid', ''),
            command=log.get('command', ''),
            output=log.get('output', ''),
            attack_type=log.get('attack_type', ''),
            mitre_technique=log.get('mitre_technique', 'T1078'),
            event_risk_score=log.get('event_risk_score', 0),
            username=log.get('username', ''),
            success=log.get('success', False)
        ))
    return rows


def build_incident_rows(sessions: Dict[str, Dict]) -> List[Incident]:
    """Build SQLAlchemy incident rows from session event chains."""
    incident_rows = []

    for session_id, session_data in sessions.items():
        journey = sorted(session_data['events'], key=lambda x: x.get('timestamp', ''))
        chain = detect_attack_chain(journey)

        if chain:
            incident_rows.append(Incident(
                session_id=session_id,
                type=chain['type'],
                severity=chain['severity'],
                description=chain['description'],
            ))

            if not is_blocked(session_data.get('ip', 'unknown')):
                block_ip(
                    session_data.get('ip', 'unknown'),
                    chain['description'],
                    session_data.get('risk_score', 0),
                )

        if session_data.get('risk_score', 0) > 30:
            incident_rows.append(Incident(
                session_id=session_id,
                type='High Risk Session',
                severity='High',
                description='Session risk exceeded threshold and requires response.',
            ))

            if not is_blocked(session_data.get('ip', 'unknown')):
                block_ip(
                    session_data.get('ip', 'unknown'),
                    'High risk session detected',
                    session_data.get('risk_score', 0),
                )

    return incident_rows


def clear_database(db_session):
    """Delete all existing rows from the database."""
    db_session.query(Incident).delete()
    db_session.query(AttackerProfile).delete()
    db_session.query(Blacklist).delete()
    db_session.query(Event).delete()
    db_session.query(Log).delete()
    db_session.query(Session).delete()
    db_session.commit()


def load_logs_to_database(log_file: str = DATA_FILE, clear_existing: bool = True) -> None:
    """Load parsed Cowrie logs into the SQLite database."""
    init_db()
    raw_logs = read_logs(log_file)
    if not raw_logs:
        raise FileNotFoundError(f"No logs found in {log_file}")

    clean_logs = get_clean_logs(raw_logs)
    classified_logs = classify_logs(clean_logs)
    scored_logs = [score_event(log) for log in classified_logs]
    sessions = group_by_session(scored_logs)

    db = SessionLocal()
    try:
        if clear_existing:
            clear_database(db)

        session_rows = build_session_rows(sessions)
        event_rows = build_event_rows(sessions)
        log_rows = build_log_rows(scored_logs)
        profile_rows = build_attacker_profile_rows(scored_logs, sessions)
        incident_rows = build_incident_rows(sessions)

        db.add_all(session_rows)
        db.add_all(event_rows)
        db.add_all(log_rows)
        db.add_all(profile_rows)
        db.add_all(incident_rows)
        db.commit()

        print(
            f"Database updated with {len(session_rows)} sessions, {len(event_rows)} events, {len(log_rows)} logs, "
            f"{len(profile_rows)} attacker profiles, {len(incident_rows)} incidents."
        )
    finally:
        db.close()


def inspect_database():
    """Inspect the database and print counts for each table."""
    db = SessionLocal()
    try:
        session_count = db.query(Session).count()
        event_count = db.query(Event).count()
        log_count = db.query(Log).count()
        blacklist_count = db.query(Blacklist).count()
        profile_count = db.query(AttackerProfile).count()
        incident_count = db.query(Incident).count()
        print(f"Sessions: {session_count}")
        print(f"Events: {event_count}")
        print(f"Logs: {log_count}")
        print(f"Blacklist entries: {blacklist_count}")
        print(f"Attacker profiles: {profile_count}")
        print(f"Incidents: {incident_count}")
    finally:
        db.close()


if __name__ == '__main__':
    import os
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    default_log = os.path.join(root, 'data', 'cowrie.json')
    load_logs_to_database(default_log)
    inspect_database()
