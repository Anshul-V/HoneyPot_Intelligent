"""
Helper Utilities
"""

from datetime import datetime
from typing import Dict, Any

def format_timestamp(ts: str) -> str:
    """Format timestamp for display"""
    try:
        dt = datetime.fromisoformat(ts.replace('Z', '+00:00'))
        return dt.strftime('%Y-%m-%d %H:%M:%S')
    except:
        return ts

def get_unique_ips(logs: list) -> set:
    """Get unique IPs from logs"""
    return set(log.get('src_ip') for log in logs if log.get('src_ip'))

def get_attack_distribution(logs: list) -> Dict[str, int]:
    """Get distribution of attack types"""
    distribution = {}
    for log in logs:
        attack_type = log.get('attack_type', 'Unknown')
        distribution[attack_type] = distribution.get(attack_type, 0) + 1
    return distribution

def get_risk_distribution(sessions: Dict) -> Dict[str, int]:
    """Get distribution of risk levels"""
    distribution = {'Low': 0, 'Medium': 0, 'High': 0}
    for session in sessions.values():
        risk_level = session.get('risk_level', 'Low')
        if risk_level in distribution:
            distribution[risk_level] += 1
    return distribution

def get_ip_risk_mapping(sessions: Dict) -> Dict[str, float]:
    """Get mapping of IPs to their risk scores"""
    mapping = {}
    for session in sessions.values():
        ip = session.get('ip', 'unknown')
        risk = session.get('risk_score', 0)
        mapping[ip] = max(mapping.get(ip, 0), risk)
    return mapping
