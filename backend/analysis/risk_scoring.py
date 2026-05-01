"""
Risk Scoring Module - Assigns severity scores to attacks
"""

from typing import Dict, List, Tuple
from config import RISK_THRESHOLDS

def calculate_risk(events: List[Dict]) -> Tuple[int, str]:
    """
    Calculate cumulative risk score from a list of events
    
    Args:
        events: List of event dictionaries
        
    Returns:
        Tuple of (score, risk_level)
    """
    score = 0
    
    for event in events:
        attack_type = event.get('attack_type', 'Unknown')
        eventid = event.get('eventid', '')
        
        # Score failed login attempts
        if eventid == 'cowrie.login.attempt' and not event.get('success', False):
            score += 1
        
        # Score by attack type
        if attack_type == 'Malware_Download':
            score += 20
        elif attack_type == 'Privilege_Escalation':
            score += 15
        elif attack_type == 'Reverse_Shell':
            score += 25
        elif attack_type == 'Brute_Force':
            score += 2
        elif attack_type == 'Reconnaissance':
            score += 5
    
    # Determine risk level
    risk_level = get_risk_level(score)
    
    return score, risk_level

def get_risk_level(score: int) -> str:
    """
    Determine risk level from score
    
    Args:
        score: Risk score
        
    Returns:
        Risk level string
    """
    if score < RISK_THRESHOLDS['LOW'][1]:
        return 'Low'
    elif score < RISK_THRESHOLDS['MEDIUM'][1]:
        return 'Medium'
    else:
        return 'High'

def score_event(event: Dict) -> Dict:
    """
    Add risk score to individual event
    
    Args:
        event: Event dictionary
        
    Returns:
        Event with added 'risk_score' field
    """
    # Individual event risk based on type
    attack_type = event.get('attack_type', 'Unknown')
    eventid = event.get('eventid', '')
    
    event_score = 0
    if eventid == 'cowrie.login.attempt' and not event.get('success', False):
        event_score = 1
    elif attack_type == 'Malware_Download':
        event_score = 20
    elif attack_type == 'Privilege_Escalation':
        event_score = 15
    elif attack_type == 'Reverse_Shell':
        event_score = 25
    
    event['event_risk_score'] = event_score
    return event
