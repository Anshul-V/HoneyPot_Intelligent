"""
Classifier Module - Categorizes attacks based on commands and patterns
"""

from typing import Dict
from config import ATTACK_PATTERNS, MITRE_MAPPING

def classify_command(command: str) -> str:
    """
    Classify a command into an attack type
    
    Args:
        command: The command string
        
    Returns:
        Attack type classification
    """
    if not command:
        return 'Unknown'
    
    command_lower = command.lower()
    
    for attack_type, patterns in ATTACK_PATTERNS.items():
        for pattern in patterns:
            if pattern.lower() in command_lower:
                return attack_type
    
    return 'Other'

def classify_event(event: Dict) -> Dict:
    """
    Classify a log event and attach attack type
    
    Args:
        event: Log event dictionary
        
    Returns:
        Event with added 'attack_type' and 'mitre_technique' fields
    """
    event['attack_type'] = classify_command(event.get('command', ''))
    
    # Brute force detection
    if event.get('eventid') == 'cowrie.login.attempt' and not event.get('success', False):
        event['attack_type'] = 'Brute_Force'
    
    # Add MITRE ATT&CK technique
    event['mitre_technique'] = MITRE_MAPPING.get(event['attack_type'], 'T1078')
    
    return event

def classify_logs(logs: list) -> list:
    """
    Classify all logs
    
    Args:
        logs: List of log dictionaries
        
    Returns:
        List of classified logs
    """
    classified = [classify_event(log) for log in logs]
    return classified
