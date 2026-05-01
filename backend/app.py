"""
Main Flask application for Intelligent Honeypot Dashboard
"""

import json
import os
from flask import Flask, render_template, jsonify, abort
from sqlalchemy import func
from config import PORT, DEBUG
from database.models import (
    SessionLocal,
    Log,
    Session,
    Event,
    Blacklist,
    AttackerProfile,
    Incident,
    init_db,
)

# Initialize Flask app
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
FRONTEND_DIR = os.path.abspath(os.path.join(BASE_DIR, '..', 'frontend'))
app = Flask(__name__, template_folder=os.path.join(FRONTEND_DIR, 'templates'), static_folder=os.path.join(FRONTEND_DIR, 'static'))
app.config['JSON_SORT_KEYS'] = False

# Ensure database tables exist before serving requests
init_db()


def serialize_log(log: Log) -> dict:
    return {
        'id': log.id,
        'timestamp': log.timestamp.isoformat() if log.timestamp else None,
        'src_ip': log.src_ip,
        'session_id': log.session_id,
        'eventid': log.eventid,
        'command': log.command,
        'output': log.output,
        'attack_type': log.attack_type,
        'mitre_technique': log.mitre_technique,
        'event_risk_score': log.event_risk_score,
        'username': log.username,
        'success': log.success,
    }


def serialize_session(session: Session) -> dict:
    attack_types = []
    try:
        attack_types = json.loads(session.attack_types) if session.attack_types else []
    except Exception:
        attack_types = [session.attack_types] if session.attack_types else []

    return {
        'session_id': session.session_id,
        'src_ip': session.src_ip,
        'start_time': session.start_time.isoformat() if session.start_time else None,
        'end_time': session.end_time.isoformat() if session.end_time else None,
        'risk_score': session.risk_score,
        'risk_level': session.risk_level,
        'event_count': session.event_count,
        'attack_types': attack_types,
    }


def serialize_blacklist(entry: Blacklist) -> dict:
    return {
        'ip': entry.ip,
        'reason': entry.reason,
        'timestamp': entry.timestamp.isoformat() if entry.timestamp else None,
        'risk_score': entry.risk_score,
    }


def serialize_attacker_profile(profile: AttackerProfile) -> dict:
    attack_types = []
    try:
        attack_types = json.loads(profile.attack_types) if profile.attack_types else []
    except Exception:
        attack_types = [profile.attack_types] if profile.attack_types else []

    return {
        'ip': profile.ip,
        'country': profile.country,
        'city': profile.city,
        'asn': profile.asn,
        'total_attacks': profile.total_attacks,
        'risk_level': profile.risk_level,
        'attack_types': attack_types,
        'repeat_offender': profile.repeat_offender,
    }


def serialize_incident(incident: Incident) -> dict:
    return {
        'id': incident.id,
        'session_id': incident.session_id,
        'type': incident.type,
        'severity': incident.severity,
        'description': incident.description,
    }


def serialize_event(event: Event) -> dict:
    return {
        'id': event.id,
        'session_id': event.session_id,
        'event_sequence': event.event_sequence,
        'timestamp': event.timestamp.isoformat() if event.timestamp else None,
        'eventid': event.eventid,
        'command': event.command,
        'output': event.output,
        'attack_type': event.attack_type,
        'mitre_technique': event.mitre_technique,
        'event_risk_score': event.event_risk_score,
        'username': event.username,
        'success': event.success,
    }


def detect_multi_stage_attack(events: list) -> bool:
    failed_login = False
    successful_login = False

    for event in events:
        if event.eventid == 'cowrie.login.attempt' and event.attack_type == 'Brute_Force' and event.success is False:
            failed_login = True
            continue

        if failed_login and event.eventid == 'cowrie.login.attempt' and event.success is True:
            successful_login = True
            continue

        if successful_login and event.attack_type == 'Privilege_Escalation':
            return True

    return False


def get_db_session():
    return SessionLocal()


@app.route('/')
def index():
    return render_template('index.html')


@app.route('/sessions')
def sessions_page():
    return render_template('sessions.html')


@app.route('/session/<string:session_id>')
def session_detail_page(session_id):
    return render_template('session_detail.html', session_id=session_id)


@app.route('/stats')
def stats_page():
    return render_template('stats.html')


@app.route('/api/logs')
def get_logs():
    db = get_db_session()
    try:
        logs = db.query(Log).order_by(Log.timestamp).all()
        return jsonify({'logs': [serialize_log(log) for log in logs]})
    finally:
        db.close()


@app.route('/api/sessions')
def get_sessions():
    db = get_db_session()
    try:
        sessions = db.query(Session).order_by(Session.start_time).all()
        return jsonify({'sessions': [serialize_session(session) for session in sessions]})
    finally:
        db.close()


@app.route('/api/session/<string:session_id>')
def get_session_detail(session_id):
    db = get_db_session()
    try:
        session = db.query(Session).filter(Session.session_id == session_id).first()
        if not session:
            abort(404, description='Session not found')

        events = db.query(Event).filter(Event.session_id == session_id).order_by(Event.event_sequence).all()
        incidents = db.query(Incident).filter(Incident.session_id == session_id).all()
        session_data = serialize_session(session)
        session_data['incidents'] = [serialize_incident(i) for i in incidents]
        if incidents:
            session_data['attack_chain_type'] = incidents[0].type
            session_data['attack_chain_severity'] = incidents[0].severity
            session_data['attack_chain_description'] = incidents[0].description

        return jsonify({
            'session': session_data,
            'events': [serialize_event(event) for event in events],
        })
    finally:
        db.close()


@app.route('/api/blacklist')
def get_blacklist():
    db = get_db_session()
    try:
        entries = db.query(Blacklist).order_by(Blacklist.timestamp.desc()).all()
        return jsonify({'blacklist': [serialize_blacklist(entry) for entry in entries]})
    finally:
        db.close()


@app.route('/api/incidents')
def get_incidents():
    db = get_db_session()
    try:
        incidents = db.query(Incident).order_by(Incident.id.desc()).all()
        return jsonify({'incidents': [serialize_incident(i) for i in incidents]})
    finally:
        db.close()


@app.route('/api/attackers')
def get_attackers():
    db = get_db_session()
    try:
        profiles = db.query(AttackerProfile).order_by(AttackerProfile.total_attacks.desc()).all()
        country_count = {}
        for profile in profiles:
            country = profile.country or 'Unknown'
            country_count[country] = country_count.get(country, 0) + 1

        top_countries = sorted(
            [{'country': country, 'count': count} for country, count in country_count.items()],
            key=lambda x: x['count'],
            reverse=True
        )[:5]

        repeat_offenders = [serialize_attacker_profile(p) for p in profiles if p.repeat_offender]

        return jsonify({
            'attackers': [serialize_attacker_profile(p) for p in profiles],
            'top_countries': top_countries,
            'repeat_offenders': repeat_offenders,
        })
    finally:
        db.close()


@app.route('/api/live-feed')
def get_live_feed():
    db = get_db_session()
    try:
        logs = db.query(Log).order_by(Log.timestamp.desc()).limit(20).all()
        return jsonify({'live_feed': [serialize_log(log) for log in reversed(logs)]})
    finally:
        db.close()


@app.route('/api/stats')
def get_stats():
    db = get_db_session()
    try:
        total_attacks = db.query(Log).count()
        unique_ips = db.query(func.count(func.distinct(Log.src_ip))).scalar() or 0
        total_sessions = db.query(Session).count()

        successful_logins = db.query(Log).filter(Log.eventid == 'cowrie.login.attempt', Log.success == True).count()
        failed_logins = db.query(Log).filter(Log.eventid == 'cowrie.login.attempt', Log.success == False).count()
        avg_risk_score = float(db.query(func.avg(Session.risk_score)).scalar() or 0)

        attack_distribution = {
            attack_type: count
            for attack_type, count in db.query(Log.attack_type, func.count(Log.id)).group_by(Log.attack_type).all()
        }

        top_attackers = [
            {'src_ip': src_ip, 'count': count}
            for src_ip, count in db.query(Log.src_ip, func.count(Log.id)).group_by(Log.src_ip).order_by(func.count(Log.id).desc()).limit(5).all()
        ]

        risk_distribution = {
            risk_level: count
            for risk_level, count in db.query(Session.risk_level, func.count(Session.session_id)).group_by(Session.risk_level).all()
        }

        blocked_ips_count = db.query(Blacklist).count()
        incidents = db.query(Incident).order_by(Incident.id.desc()).all()
        incident_count = len(incidents)
        repeat_offenders_count = db.query(AttackerProfile).filter(AttackerProfile.repeat_offender == True).count()

        country_count = {
            country: count
            for country, count in db.query(AttackerProfile.country, func.count(AttackerProfile.id)).group_by(AttackerProfile.country).all()
        }

        sessions = db.query(Session).order_by(Session.start_time).all()
        sessions_dict = {s.session_id: s for s in sessions}
        
        alerts = []
        for session in sessions:
            if session.risk_score and session.risk_score > 30:
                alerts.append({
                    'session_id': session.session_id,
                    'message': f'High-risk session detected with score {session.risk_score}.',
                    'type': 'Risk Alert',
                })

        top_sessions = [
            serialize_session(s)
            for s in db.query(Session).order_by(Session.risk_score.desc()).limit(5).all()
        ]
        
        # Build multi-stage incidents with session data
        multi_stage_incidents = []
        for incident in incidents:
            session = sessions_dict.get(incident.session_id)
            if session:
                try:
                    attack_types = json.loads(session.attack_types) if session.attack_types else []
                except:
                    attack_types = [session.attack_types] if session.attack_types else []
                
                multi_stage_incidents.append({
                    'session_id': incident.session_id,
                    'src_ip': session.src_ip,
                    'risk_score': session.risk_score,
                    'risk_level': session.risk_level,
                    'attack_types': attack_types
                })

        return jsonify({
            'total_attacks': total_attacks,
            'unique_ips': unique_ips,
            'total_sessions': total_sessions,
            'avg_risk_score': round(avg_risk_score, 1),
            'successful_logins': successful_logins,
            'failed_logins': failed_logins,
            'attack_distribution': attack_distribution,
            'risk_distribution': risk_distribution,
            'top_attackers': top_attackers,
            'top_sessions': top_sessions,
            'blocked_ips_count': blocked_ips_count,
            'repeat_offenders_count': repeat_offenders_count,
            'top_countries': sorted([{'country': country or 'Unknown', 'count': count} for country, count in country_count.items()], key=lambda x: x['count'], reverse=True)[:5],
            'incidents': [serialize_incident(i) for i in incidents],
            'multi_stage_incidents': multi_stage_incidents,
            'alerts': alerts,
            'incident_count': incident_count,
        })
    finally:
        db.close()


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=PORT, debug=DEBUG)
