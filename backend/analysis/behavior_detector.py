"""Advanced attack chain detection for session events."""

from typing import Dict, List, Optional


def detect_attack_chain(session_events: List[Dict]) -> Optional[Dict[str, str]]:
    """Detect known attack chains based on ordered session events."""
    if not session_events:
        return None

    attack_types = [event.get('attack_type', 'Unknown') for event in session_events]
    event_ids = [event.get('eventid', '') for event in session_events]
    success_login = any(event.get('eventid') == 'cowrie.login.attempt' and event.get('success') for event in session_events)
    has_bruteforce = 'Brute_Force' in attack_types
    has_recon = 'Reconnaissance' in attack_types
    has_priv = 'Privilege_Escalation' in attack_types
    has_malware = 'Malware_Download' in attack_types
    has_reverse_shell = 'Reverse_Shell' in attack_types

    if has_bruteforce and success_login and has_recon and has_malware:
        return {
            'type': 'Brute Force Intrusion with Malware Execution',
            'severity': 'Critical',
            'description': 'Detected a full chain from brute force to successful login, reconnaissance, and malware download.'
        }

    if has_recon and has_priv:
        return {
            'type': 'Reconnaissance with Privilege Escalation',
            'severity': 'High',
            'description': 'Reconnaissance activity followed by a privilege escalation attempt.'
        }

    if has_bruteforce and success_login and has_reverse_shell:
        return {
            'type': 'Brute Force and Reverse Shell',
            'severity': 'Critical',
            'description': 'Detected brute force credentials followed by a reverse shell attempt.'
        }

    if has_priv and has_malware:
        return {
            'type': 'Privilege Escalation with Malware Download',
            'severity': 'High',
            'description': 'Detected privilege escalation activity coupled with malware download behavior.'
        }

    if has_bruteforce and success_login:
        return {
            'type': 'Successful Brute Force Intrusion',
            'severity': 'Medium',
            'description': 'Detected a successful login after brute force attempts.'
        }

    return None
