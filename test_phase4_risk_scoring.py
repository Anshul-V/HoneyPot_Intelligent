"""
Test script for Phase 4: Risk Scoring validation
"""

import sys
import os
import json

# Add backend to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'backend'))

from parser.log_parser import read_logs, get_clean_logs
from analysis.classifier import classify_logs
from analysis.risk_scoring import calculate_risk, score_event

def test_risk_scoring():
    """Test the risk scoring engine"""
    
    log_file = os.path.join(os.path.dirname(__file__), 'data', 'cowrie.json')
    
    print("=" * 80)
    print("PHASE 4: RISK SCORING TEST")
    print("=" * 80)
    
    # Step 1: Load, clean, and classify logs
    print("\n[STEP 1] Loading and classifying logs...")
    raw_logs = read_logs(log_file)
    clean_logs = get_clean_logs(raw_logs)
    classified_logs = classify_logs(clean_logs)
    
    # Add event-level risk scores
    scored_logs = [score_event(log) for log in classified_logs]
    print(f"✅ Prepared {len(scored_logs)} logs with risk scores")
    
    # Step 2: Group by session for session-level risk
    print("\n[STEP 2] Grouping logs by session...")
    sessions = {}
    for log in scored_logs:
        session_id = log.get('session', 'unknown')
        if session_id not in sessions:
            sessions[session_id] = []
        sessions[session_id].append(log)
    print(f"✅ Found {len(sessions)} sessions")
    
    # Step 3: Calculate session-level risk
    print("\n[STEP 3] Calculating session-level risk scores...")
    session_risks = {}
    for session_id, events in sessions.items():
        score, risk_level = calculate_risk(events)
        session_risks[session_id] = {
            'score': score,
            'risk_level': risk_level,
            'event_count': len(events),
            'ip': events[0].get('src_ip', 'unknown')
        }
    
    print(f"✅ Calculated risks for {len(session_risks)} sessions")
    
    # Step 4: Show risk distribution
    print("\n[STEP 4] Risk distribution analysis...")
    risk_distribution = {'Low': 0, 'Medium': 0, 'High': 0}
    for session_id, risk_data in session_risks.items():
        level = risk_data['risk_level']
        risk_distribution[level] = risk_distribution.get(level, 0) + 1
    
    print(f"\n📊 Risk level distribution:")
    total_sessions = len(session_risks)
    for level in ['Low', 'Medium', 'High']:
        count = risk_distribution.get(level, 0)
        percentage = (count / total_sessions) * 100 if total_sessions > 0 else 0
        print(f"   • {level}: {count} sessions ({percentage:.1f}%)")
    
    # Step 5: Show high-risk sessions
    print("\n[STEP 5] High-risk sessions...")
    high_risk = [(sid, data) for sid, data in session_risks.items() if data['risk_level'] == 'High']
    
    if high_risk:
        print(f"\n⚠️  HIGH RISK SESSIONS ({len(high_risk)}):")
        for session_id, risk_data in sorted(high_risk, key=lambda x: x[1]['score'], reverse=True):
            print(f"\n   Session: {session_id}")
            print(f"   IP: {risk_data['ip']}")
            print(f"   Risk Score: {risk_data['score']}")
            print(f"   Events: {risk_data['event_count']}")
    else:
        print("\n✅ No high-risk sessions detected")
    
    # Step 6: Show medium-risk sessions
    medium_risk = [(sid, data) for sid, data in session_risks.items() if data['risk_level'] == 'Medium']
    if medium_risk:
        print(f"\n⚠️  MEDIUM RISK SESSIONS ({len(medium_risk)}):")
        for session_id, risk_data in sorted(medium_risk, key=lambda x: x[1]['score'], reverse=True)[:3]:
            print(f"\n   Session: {session_id}")
            print(f"   IP: {risk_data['ip']}")
            print(f"   Risk Score: {risk_data['score']}")
            print(f"   Events: {risk_data['event_count']}")
    
    # Step 7: Show detailed scoring breakdown
    print("\n[STEP 6] Detailed scoring breakdown...")
    print(f"\n📋 Session score summary:")
    for session_id, risk_data in sorted(session_risks.items(), key=lambda x: x[1]['score'], reverse=True):
        print(f"   • {session_id} ({risk_data['ip']}): Score={risk_data['score']} [{risk_data['risk_level']}]")
    
    # Step 8: Event-level risk analysis
    print("\n[STEP 7] Event-level risk analysis...")
    high_value_events = [log for log in scored_logs if log.get('event_risk_score', 0) > 0]
    print(f"\n📊 High-risk events: {len(high_value_events)} out of {len(scored_logs)}")
    
    if high_value_events:
        print(f"\n   Top risky events:")
        for log in sorted(high_value_events, key=lambda x: x.get('event_risk_score', 0), reverse=True)[:5]:
            print(f"      • {log.get('attack_type', 'Unknown')} ({log.get('eventid', '')}): +{log.get('event_risk_score', 0)} points")
            if log.get('command'):
                print(f"        Command: {log['command']}")
    
    # Step 9: Save scored logs
    print("\n[STEP 8] Saving risk-scored logs...")
    output_file = os.path.join(os.path.dirname(__file__), 'data', 'scored_logs.json')
    with open(output_file, 'w') as f:
        for log in scored_logs:
            json.dump(log, f)
            f.write('\n')
    
    risk_summary = os.path.join(os.path.dirname(__file__), 'data', 'session_risks.json')
    with open(risk_summary, 'w') as f:
        json.dump(session_risks, f, indent=2)
    
    print(f"✅ Saved scored logs to {output_file}")
    print(f"✅ Saved session risk summary to {risk_summary}")
    
    print("\n" + "=" * 80)
    print("✅ PHASE 4 RISK SCORING TEST PASSED!")
    print("=" * 80)
    
    return True

if __name__ == '__main__':
    try:
        success = test_risk_scoring()
        sys.exit(0 if success else 1)
    except Exception as e:
        print(f"\n❌ ERROR: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)
