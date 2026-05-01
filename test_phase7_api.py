"""
Test the Flask API endpoints for Phase 7.
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'backend'))

from app import app


def run_tests():
    client = app.test_client()

    endpoints = [
        ('/api/stats', 200),
        ('/api/sessions', 200),
        ('/api/logs', 200),
        ('/api/session/a1b2c3d4e5f6', 200),
    ]

    for endpoint, expected in endpoints:
        response = client.get(endpoint)
        print(f'{endpoint} -> {response.status_code}')
        if response.status_code != expected:
            print('FAILED:', endpoint, 'expected', expected, 'got', response.status_code)
            print(response.get_data(as_text=True))
            return False
        print(response.get_json())

    print('✅ API test passed')
    return True


if __name__ == '__main__':
    success = run_tests()
    sys.exit(0 if success else 1)
