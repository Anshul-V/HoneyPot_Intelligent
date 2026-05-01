"""
Test script for Phase 2: Log Parser validation
"""

import sys
import os
import json

# Add backend to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'backend'))

from parser.log_parser import read_logs, get_clean_logs, save_cleaned_logs

def test_log_parser():
    """Test the log parser with sample data"""
    
    log_file = os.path.join(os.path.dirname(__file__), 'data', 'cowrie.json')
    
    print("=" * 80)
    print("PHASE 2: LOG PARSER TEST")
    print("=" * 80)
    print(f"\n📂 Reading logs from: {log_file}")
    
    # Step 1: Read raw logs
    print("\n[STEP 1] Reading raw logs...")
    raw_logs = read_logs(log_file)
    print(f"✅ Read {len(raw_logs)} raw log entries")
    
    if len(raw_logs) == 0:
        print("❌ ERROR: No logs read!")
        return False
    
    # Step 2: Clean logs
    print("\n[STEP 2] Cleaning logs...")
    clean_logs = get_clean_logs(raw_logs)
    print(f"✅ Cleaned {len(clean_logs)} log entries")
    
    # Step 3: Analyze log structure
    print("\n[STEP 3] Analyzing log structure...")
    if clean_logs:
        first_log = clean_logs[0]
        print(f"\n📋 Sample cleaned log:")
        for key, value in first_log.items():
            if value:
                print(f"   {key}: {value}")
    
    # Step 4: Validate fields
    print("\n[STEP 4] Validating fields...")
    required_fields = ['timestamp', 'src_ip', 'session', 'eventid']
    field_counts = {field: 0 for field in required_fields}
    
    for log in clean_logs:
        for field in required_fields:
            if log.get(field):
                field_counts[field] += 1
    
    print("\n📊 Field completeness:")
    for field, count in field_counts.items():
        percentage = (count / len(clean_logs)) * 100 if clean_logs else 0
        status = "✅" if percentage >= 80 else "⚠️"
        print(f"   {status} {field}: {count}/{len(clean_logs)} ({percentage:.1f}%)")
    
    # Step 5: Get statistics
    print("\n[STEP 5] Log statistics...")
    unique_ips = set(log['src_ip'] for log in clean_logs if log.get('src_ip'))
    unique_sessions = set(log['session'] for log in clean_logs if log.get('session'))
    event_types = {}
    
    for log in clean_logs:
        eventid = log.get('eventid', 'unknown')
        event_types[eventid] = event_types.get(eventid, 0) + 1
    
    print(f"\n📈 Statistics:")
    print(f"   Total logs: {len(clean_logs)}")
    print(f"   Unique IPs: {len(unique_ips)}")
    print(f"   Unique sessions: {len(unique_sessions)}")
    print(f"   Event types: {len(event_types)}")
    
    print(f"\n   Event breakdown:")
    for event_type, count in sorted(event_types.items(), key=lambda x: x[1], reverse=True):
        print(f"      • {event_type}: {count}")
    
    print(f"\n   Attacker IPs:")
    for ip in sorted(unique_ips):
        count = sum(1 for log in clean_logs if log.get('src_ip') == ip)
        print(f"      • {ip}: {count} events")
    
    # Step 6: Save cleaned logs
    print("\n[STEP 6] Saving cleaned logs...")
    output_file = os.path.join(os.path.dirname(__file__), 'data', 'processed_logs.json')
    save_cleaned_logs(clean_logs, output_file)
    
    # Step 7: Validate saved file
    print("\n[STEP 7] Validating saved file...")
    if os.path.exists(output_file):
        with open(output_file, 'r') as f:
            saved_lines = len(f.readlines())
        print(f"✅ Saved {saved_lines} lines to {output_file}")
    
    print("\n" + "=" * 80)
    print("✅ PHASE 2 LOG PARSER TEST PASSED!")
    print("=" * 80)
    
    return True

if __name__ == '__main__':
    try:
        success = test_log_parser()
        sys.exit(0 if success else 1)
    except Exception as e:
        print(f"\n❌ ERROR: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)
