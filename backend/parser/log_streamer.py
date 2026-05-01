"""Real-time log streamer for processing new Cowrie log entries."""

import json
import os
import time
import threading
from typing import Callable, List
from parser.log_parser import extract_fields
from analysis.classifier import classify_event
from analysis.risk_scoring import score_event


def process_new_entries(lines: List[str], callback: Callable[[List[dict]], None]) -> None:
    """Process newly appended log lines and send structured events to a callback."""
    entries = []
    for raw_line in lines:
        raw_line = raw_line.strip()
        if not raw_line:
            continue
        try:
            raw_entry = json.loads(raw_line)
        except json.JSONDecodeError:
            continue

        cleaned = extract_fields(raw_entry)
        classified = classify_event(cleaned)
        scored = score_event(classified)
        entries.append(scored)

    if entries:
        callback(entries)


def _tail_file(log_file: str, callback: Callable[[List[str]], None], poll_interval: float, stop_event: threading.Event):
    try:
        with open(log_file, 'r', encoding='utf-8', errors='ignore') as handle:
            handle.seek(0, os.SEEK_END)
            while not stop_event.is_set():
                new_lines = handle.readlines()
                if new_lines:
                    callback(new_lines)
                time.sleep(poll_interval)
    except FileNotFoundError:
        raise RuntimeError(f"Log file not found: {log_file}")


def stream_logs(log_file: str, callback: Callable[[List[dict]], None], poll_interval: float = 1.0):
    """Continuously tail a log file and dispatch new entries."""
    stop_event = threading.Event()
    thread = threading.Thread(target=_tail_file, args=(log_file, lambda lines: process_new_entries(lines, callback), poll_interval, stop_event), daemon=True)
    thread.start()
    return stop_event

if __name__ == '__main__':
    import sys
    from config import LOG_FILE

    def default_callback(entries):
        print(f"Processed {len(entries)} new log entries")
        for entry in entries:
            print(entry)

    source_file = sys.argv[1] if len(sys.argv) > 1 else LOG_FILE
    print(f"Streaming logs from {source_file}")
    stream_logs(source_file, default_callback)
    while True:
        time.sleep(1)
