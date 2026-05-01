"""
Populate the SQLite database from Cowrie JSON logs.
"""
import os
import sys

PROJECT_ROOT = os.path.dirname(os.path.abspath(__file__))
BACKEND_ROOT = os.path.join(PROJECT_ROOT, 'backend')
if BACKEND_ROOT not in sys.path:
    sys.path.insert(0, BACKEND_ROOT)

from database.loader import load_logs_to_database, inspect_database

if __name__ == '__main__':
    default_log = os.path.join(PROJECT_ROOT, 'data', 'cowrie.json')
    load_logs_to_database(default_log)
    inspect_database()
