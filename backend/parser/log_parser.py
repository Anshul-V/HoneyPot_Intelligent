"""
Log Parser Module - Extracts structured fields from Cowrie JSON logs
"""

import json
from datetime import datetime
from typing import List, Dict, Any

def read_logs(log_file: str) -> List[Dict[str, Any]]:
    """
    Read JSON logs line-by-line from Cowrie output
    
    Args:
        log_file: Path to cowrie.json
        
    Returns:
        List of log dictionaries
    """
    logs = []
    try:
        with open(log_file, 'r') as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    log = json.loads(line)
                    logs.append(log)
                except json.JSONDecodeError as e:
                    print(f"Warning: Malformed JSON line - {e}")
                    continue
    except FileNotFoundError:
        print(f"Error: Log file not found - {log_file}")
    
    return logs

def extract_fields(log: Dict[str, Any]) -> Dict[str, Any]:
    """
    Extract and normalize structured fields from a log entry
    
    Args:
        log: Raw log dictionary
        
    Returns:
        Cleaned log dictionary with normalized fields
    """
    cleaned = {}
    
    # Extract core fields with defaults
    cleaned['timestamp'] = log.get('timestamp', '')
    cleaned['src_ip'] = log.get('src_ip', 'unknown')
    cleaned['session'] = log.get('session', 'unknown')
    cleaned['eventid'] = log.get('eventid', 'unknown')
    cleaned['command'] = log.get('command', '')
    cleaned['output'] = log.get('output', '')
    cleaned['username'] = log.get('username', '')
    cleaned['password'] = log.get('password', '')
    cleaned['success'] = log.get('success', False)
    
    return cleaned

def get_clean_logs(logs: List[Dict]) -> List[Dict]:
    """
    Clean and normalize all logs
    
    Args:
        logs: List of raw log dictionaries
        
    Returns:
        List of cleaned log dictionaries
    """
    clean_logs = [extract_fields(log) for log in logs]
    return clean_logs

def save_cleaned_logs(logs: List[Dict], output_file: str) -> None:
    """
    Save cleaned logs to a new file
    
    Args:
        logs: List of cleaned log dictionaries
        output_file: Path to output file
    """
    try:
        with open(output_file, 'w') as f:
            for log in logs:
                json.dump(log, f)
                f.write('\n')
        print(f"Saved {len(logs)} cleaned logs to {output_file}")
    except IOError as e:
        print(f"Error saving logs: {e}")
