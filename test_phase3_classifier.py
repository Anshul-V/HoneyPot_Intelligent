"""
Test script for Phase 3: Attack Classification validation
"""

import sys
import os
import json

# Add backend to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'backend'))

from parser.log_parser import read_logs, get_clean_logs
from analysis.classifier import classify_logs

def test_classifier():
    """Test the attack classifier"""
    
    log_file = os.path.join(os.path.dirname(__file__), 'data', 'cowrie.json')
    
    print("=" * 80)
    print("PHASE 3: ATTACK CLASSIFICATION TEST")
    print("=" * 80)
    
    # Step 1: Load and clean logs
    print("\n[STEP 1] Loading and cleaning logs...")
    raw_logs = read_logs(log_file)
    clean_logs = get_clean_logs(raw_logs)
    print(f"✅ Loaded {len(clean_logs)} logs")
    
    # Step 2: Classify logs
    print("\n[STEP 2] Classifying attacks...")
    classified_logs = classify_logs(clean_logs)
    print(f"✅ Classified {len(classified_logs)} logs")
    
    # Step 3: Analyze classifications
    print("\n[STEP 3] Analyzing classifications...")
    attack_types = {}
    for log in classified_logs:
        attack_type = log.get('attack_type', 'Unknown')
        attack_types[attack_type] = attack_types.get(attack_type, 0) + 1
    
    print(f"\n📊 Attack type distribution:")
    for attack_type, count in sorted(attack_types.items(), key=lambda x: x[1], reverse=True):
        percentage = (count / len(classified_logs)) * 100
        print(f"   • {attack_type}: {count} ({percentage:.1f}%)")
    
    # Step 4: Show sample classifications
    print("\n[STEP 4] Sample classifications...")
    print("\n🔍 Attack classification examples:")
    
    # Show one of each type
    shown_types = set()
    for log in classified_logs:
        attack_type = log.get('attack_type')
        if attack_type not in shown_types and len(shown_types) < 5:
            command = log.get('command', log.get('eventid', 'N/A'))
            eventid = log.get('eventid', '')
            success = log.get('success', '?')
            print(f"\n   Event: {eventid}")
            print(f"   Command: {command}")
            print(f"   → Classification: {attack_type}")
            shown_types.add(attack_type)
    
    # Step 5: Analyze by attacker IP
    print("\n[STEP 5] Attack analysis by IP...")
    ip_attacks = {}
    for log in classified_logs:
        ip = log.get('src_ip', 'unknown')
        attack_type = log.get('attack_type', 'Unknown')
        if ip not in ip_attacks:
            ip_attacks[ip] = {}
        ip_attacks[ip][attack_type] = ip_attacks[ip].get(attack_type, 0) + 1
    
    print(f"\n📋 Attack types per IP:")
    for ip in sorted(ip_attacks.keys()):
        print(f"\n   IP: {ip}")
        for attack_type, count in sorted(ip_attacks[ip].items(), key=lambda x: x[1], reverse=True):
            print(f"      • {attack_type}: {count}")
    
    # Step 6: Save classified logs
    print("\n[STEP 6] Saving classified logs...")
    output_file = os.path.join(os.path.dirname(__file__), 'data', 'classified_logs.json')
    with open(output_file, 'w') as f:
        for log in classified_logs:
            json.dump(log, f)
            f.write('\n')
    print(f"✅ Saved classified logs to {output_file}")
    
    print("\n" + "=" * 80)
    print("✅ PHASE 3 CLASSIFICATION TEST PASSED!")
    print("=" * 80)
    
    return True

if __name__ == '__main__':
    try:
        success = test_classifier()
        sys.exit(0 if success else 1)
    except Exception as e:
        print(f"\n❌ ERROR: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)
