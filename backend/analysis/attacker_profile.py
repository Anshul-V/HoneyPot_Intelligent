"""Attacker profiling and GeoIP enrichment."""

import json
import os
from typing import Dict, List, Optional
from collections import defaultdict
from database.models import AttackerProfile, SessionLocal
from config import ENABLE_GEOIP, GEOIP_DB_PATH

try:
    import geoip2.database
except ImportError:  # pragma: no cover
    geoip2 = None


def get_geo_info(ip: str) -> Dict[str, Optional[str]]:
    """Resolve an IP address to GeoIP fields."""
    country = 'Unknown'
    city = 'Unknown'
    asn = 'Unknown'

    if not ENABLE_GEOIP or geoip2 is None or not os.path.exists(GEOIP_DB_PATH):
        return {'country': country, 'city': city, 'asn': asn}

    try:
        with geoip2.database.Reader(GEOIP_DB_PATH) as reader:
            record = reader.city(ip)
            country = record.country.name or country
            city = record.city.name or city
            asn = str(getattr(record.traits, 'autonomous_system_number', 'Unknown'))
    except Exception:
        pass

    return {'country': country, 'city': city, 'asn': asn}


def build_attacker_profile_rows(logs: List[Dict], sessions: Dict[str, Dict]) -> List[AttackerProfile]:
    """Build attacker profile rows from logs and session data."""
    profiles = []
    logs_by_ip = defaultdict(list)
    sessions_by_ip = defaultdict(list)

    for log in logs:
        ip = log.get('src_ip', 'unknown')
        logs_by_ip[ip].append(log)

    for session in sessions.values():
        sessions_by_ip[session.get('ip', 'unknown')].append(session)

    for ip, ip_logs in logs_by_ip.items():
        attack_types = sorted({log.get('attack_type', 'Unknown') for log in ip_logs if log.get('attack_type')})
        total_attacks = len(ip_logs)
        session_list = sessions_by_ip.get(ip, [])
        risk_score = max((session.get('risk_score', 0) for session in session_list), default=0)
        risk_level = 'High' if risk_score > 30 else 'Medium' if risk_score > 10 else 'Low'
        repeat_offender = len(session_list) > 1
        geo = get_geo_info(ip)

        profiles.append(AttackerProfile(
            ip=ip,
            country=geo['country'],
            city=geo['city'],
            asn=geo['asn'],
            total_attacks=total_attacks,
            risk_level=risk_level,
            attack_types=json.dumps(attack_types),
            repeat_offender=repeat_offender,
        ))

    return profiles


def get_top_countries(limit: int = 5) -> List[Dict[str, object]]:
    """Return top attacker countries from stored attacker profiles."""
    db = SessionLocal()
    try:
        rows = db.query(AttackerProfile.country, AttackerProfile.city, AttackerProfile.asn).all()
        country_count = defaultdict(int)
        for country, _, _ in rows:
            country_count[country or 'Unknown'] += 1
        return sorted(
            [{'country': country, 'count': count} for country, count in country_count.items()],
            key=lambda x: x['count'],
            reverse=True
        )[:limit]
    finally:
        db.close()
