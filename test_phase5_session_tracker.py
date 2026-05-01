"""
Test script for Phase 5: Session Tracking validation
"""

import sys
import os
import json

# Add backend to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'backend'))

from parser.log_parser import read_logs, get_clean_logs
from analysis.classifier import classify_logs
from analysis.risk_scoring import calculate_risk, score_event
from analysis.session_tracker import group_by_session, get_session_summary, get_attacker_journey

def test_session_tracker():
    """Test the session tracking engine"""
    
    log_file = os.path.join(os.path.dirname(__file__), 'data', 'cowrie.json')
    
    print("=" * 80)
    print("PHASE 5: SESSION TRACKING TEST")
    print("=" * 80)
    
    # Step 1: Load and prepare logs
    print("\n[STEP 1] Loading and preparing logs...")
    raw_logs = read_logs(log_file)
    clean_logs = get_clean_logs(raw_logs)
    classified_logs = classify_logs(clean_logs)
    scored_logs = [score_event(log) for log in classified_logs]
    print(f"✅ Prepared {len(scored_logs)} logs")
    
    # Step 2: Group by session
    print("\n[STEP 2] Grouping logs by session...")
    sessions = group_by_session(scored_logs)
    print(f"✅ Grouped into {len(sessions)} sessions")
    
    # Step 3: Analyze each session
    print("\n[STEP 3] Analyzing sessions...")
    
    for session_id, session_data in sorted(sessions.items()):
        print(f"\n{'='*60}")
        print(f"SESSION: {session_id}")
        print(f"{'='*60}")
        
        # Get session summary
        summary = get_session_summary(session_data)
        
        print(f"\n📊 Session Summary:")
        print(f"   Attacker IP: {summary['ip']}")
        print(f"   Start time: {summary['start_time']}")
        print(f"   End time: {summary['end_time']}")
        print(f"   Total events: {summary['event_count']}")
        print(f"   Attack types: {', '.join(summary['attack_types']) if summary['attack_types'] else 'None'}")
        print(f"   Commands executed: {summary['command_count']}")
        
        # Calculate risk for this session
        print(f"\n🎯 Risk Analysis:")
        risk_score, risk_level = calculate_risk(session_data['events'])
        print(f"   Risk Score: {risk_score}")
        print(f"   Risk Level: {risk_level}")
        
        # Get attacker journey
        journey = get_attacker_journey(session_data)
        print(f"\n🗺️  Attacker Journey ({len(journey)} events):")
        
        for i, event in enumerate(journey, 1):
            timestamp = event.get('timestamp', 'N/A')
            eventid = event.get('eventid', '').replace('cowrie.', '').replace('.', ' ').title()
            
            details = ""
            if event.get('command'):
                details = f" → {event['command']}"
            elif event.get('username'):
                details = f" → {event['username']}:{event.get('password', '?')}"
            elif event.get('output'):
                output_preview = event['output'][:50].replace('\n', ' ')
                details = f" → {output_preview}..."
            
            status = ""
            if event.get('success'):
                status = " ✅"
            elif event.get('success') is False:
                status = " ❌"
            
            print(f"      {i}. [{timestamp}] {eventid}{status}{details}")
    
    # Step 4: Generate session statistics
    print(f"\n{'='*80}")
    print("OVERALL SESSION STATISTICS")
    print(f"{'='*80}")
    
    total_sessions = len(sessions)
    total_events = sum(len(s['events']) for s in sessions.values())
    avg_events = total_events / total_sessions if total_sessions > 0 else 0
    
    unique_ips = set(s['ip'] for s in sessions.values())
    unique_attack_types = set()
    for s in sessions.values():
        unique_attack_types.update(s['attack_types'])
    
    print(f"\n📈 Metrics:")
    print(f"   Total sessions: {total_sessions}")
    print(f"   Total events: {total_events}")
    print(f"   Average events per session: {avg_events:.1f}")
    print(f"   Unique attacker IPs: {len(unique_ips)}")
    print(f"   Unique attack types: {len(unique_attack_types)}")
    
    print(f"\n   Attack types used:")
    for attack_type in sorted(unique_attack_types):
        count = sum(1 for s in sessions.values() if attack_type in s['attack_types'])
        print(f"      • {attack_type}: {count} sessions")
    
    # Step 5: Save session data
    print(f"\n[STEP 4] Saving session data...")
    
    # Save detailed session data
    output_file = os.path.join(os.path.dirname(__file__), 'data', 'sessions_detailed.json')
    sessions_for_output = {}
    for session_id, session_data in sessions.items():
        # Create serializable version
        sessions_for_output[session_id] = {
            'ip': session_data['ip'],
            'event_count': session_data['event_count'],
            'start_time': session_data['start_time'],
            'end_time': session_data['end_time'],
            'attack_types': session_data['attack_types'],
            'commands': session_data['commands']
        }
        # Calculate and add risk
        risk_score, risk_level = calculate_risk(session_data['events'])
        sessions_for_output[session_id]['risk_score'] = risk_score
        sessions_for_output[session_id]['risk_level'] = risk_level
    
    with open(output_file, 'w') as f:
        json.dump(sessions_for_output, f, indent=2)
    print(f"✅ Saved session details to {output_file}")
    
    # Save session summaries (lightweight)
    summaries_file = os.path.join(os.path.dirname(__file__), 'data', 'sessions_summary.json')
    summaries = {}
    for session_id, session_data in sessions.items():
        summaries[session_id] = get_session_summary(session_data)
        risk_score, risk_level = calculate_risk(session_data['events'])
        summaries[session_id]['risk_score'] = risk_score
        summaries[session_id]['risk_level'] = risk_level
    
    with open(summaries_file, 'w') as f:
        json.dump(summaries, f, indent=2)
    print(f"✅ Saved session summaries to {summaries_file}")
    
    print(f"\n{'='*80}")
    print("✅ PHASE 5 SESSION TRACKING TEST PASSED!")
    print(f"{'='*80}\n")
    
    return True

if __name__ == '__main__':
    try:
        success = test_session_tracker()
        sys.exit(0 if success else 1)
    except Exception as e:
        print(f"\n❌ ERROR: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)
