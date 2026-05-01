"""
Entry point for the Intelligent Honeypot application
"""

import sys
import os

# Add backend to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'backend'))

from app import app
from config import PORT, DEBUG

if __name__ == '__main__':
    print(f"Starting Intelligent Honeypot Dashboard on port {PORT}...")
    app.run(host='0.0.0.0', port=PORT, debug=DEBUG)
