"""
Session Tracker Module - Tracks attacker journeys and groups events by session
"""

from typing import Dict, List
from collections import defaultdict

def group_by_session(logs: List[Dict]) -> Dict[str, Dict]:
    """
    Group logs by session ID to track attacker journey
    
    Args:
        logs: List of log dictionaries
        
    Returns:
        Dictionary with sessions as keys and event lists as values
    """
    sessions = defaultdict(lambda: {
        'session_id': '',
        'ip': 'unknown',
        'events': [],
        'event_count': 0,
        'start_time': '',
        'end_time': '',
        'risk_score': 0,
        'attack_types': set(),
        'commands': []
    })
    
    for log in logs:
        session_id = log.get('session', 'unknown')
        
        if not sessions[session_id]['session_id']:
            sessions[session_id]['session_id'] = session_id
            sessions[session_id]['ip'] = log.get('src_ip', 'unknown')
            sessions[session_id]['start_time'] = log.get('timestamp', '')
        
        sessions[session_id]['events'].append(log)
        sessions[session_id]['event_count'] += 1
        sessions[session_id]['end_time'] = log.get('timestamp', '')
        
        # Track attack types
        if 'attack_type' in log:
            sessions[session_id]['attack_types'].add(log['attack_type'])
        
        # Track commands
        if log.get('command'):
            sessions[session_id]['commands'].append(log['command'])
    
    # Convert sets to lists for JSON serialization
    for session in sessions.values():
        session['attack_types'] = list(session['attack_types'])
    
    return dict(sessions)

def get_session_summary(session: Dict) -> Dict:
    """
    Generate summary statistics for a session
    
    Args:
        session: Session dictionary
        
    Returns:
        Summary dictionary
    """
    return {
        'session_id': session.get('session_id'),
        'ip': session.get('ip'),
        'event_count': session.get('event_count', 0),
        'start_time': session.get('start_time'),
        'end_time': session.get('end_time'),
        'risk_score': session.get('risk_score', 0),
        'attack_types': session.get('attack_types', []),
        'command_count': len(session.get('commands', []))
    }

def get_attacker_journey(session: Dict) -> List[Dict]:
    """
    Get chronological list of events for attacker journey
    
    Args:
        session: Session dictionary
        
    Returns:
        Sorted list of events
    """
    events = session.get('events', [])
    # Sort by timestamp
    return sorted(events, key=lambda x: x.get('timestamp', ''))
