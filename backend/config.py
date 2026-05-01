"""
Configuration settings for the Intelligent Honeypot system
"""

import os

# Base paths
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA_DIR = os.path.join(BASE_DIR, 'data')
LOGS_DIR = os.path.join(DATA_DIR, 'logs')
DB_PATH = os.path.join(DATA_DIR, 'honeypot.db')

# Logging
LOG_FILE = os.path.join(LOGS_DIR, 'cowrie.json')

# Database
DATABASE_URL = f'sqlite:///{DB_PATH}'

# Flask settings
FLASK_ENV = 'development'
DEBUG = True
PORT = 5000

# API settings
API_PREFIX = '/api'

# Risk scoring thresholds
RISK_THRESHOLDS = {
    'LOW': (0, 10),
    'MEDIUM': (10, 30),
    'HIGH': (30, float('inf'))
}

# Attack classification patterns
ATTACK_PATTERNS = {
    'Malware_Download': ['wget', 'curl', 'python', 'pip', 'git clone'],
    'Privilege_Escalation': ['sudo', 'su', 'chmod', 'chown'],
    'Reconnaissance': ['ls', 'pwd', 'cat', 'find', 'grep', 'whoami', 'id'],
    'Brute_Force': ['login', 'ssh', 'telnet'],
    'Reverse_Shell': ['bash', 'nc', 'ncat', 'netcat', '&'],
}

# MITRE ATT&CK technique mappings
MITRE_MAPPING = {
    'Brute_Force': 'T1110',  # Brute Force
    'Malware_Download': 'T1105',  # Ingress Tool Transfer
    'Privilege_Escalation': 'T1068',  # Exploitation for Privilege Escalation
    'Reconnaissance': 'T1082',  # System Information Discovery
    'Reverse_Shell': 'T1059',  # Command and Scripting Interpreter
    'Other': 'T1078',  # Valid Accounts (fallback)
    'Unknown': 'T1078',  # Valid Accounts (fallback)
}

# GeoIP settings
GEOIP_DB_PATH = os.path.join(DATA_DIR, 'GeoLite2-City.mmdb')
ENABLE_GEOIP = False  # Set to True if GeoIP database is available

# Pagination
LOGS_PER_PAGE = 50

# Session settings
SESSION_TIMEOUT = 3600  # 1 hour in seconds

print(f"Config initialized - Data directory: {DATA_DIR}")
