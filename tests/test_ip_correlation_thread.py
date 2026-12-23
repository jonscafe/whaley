"""PCAP parsing is slow and must not run on the event loop."""
import threading
from unittest.mock import MagicMock

from app import ip_correlation


async def test_parsing_runs_off_the_event_loop(monkeypatch):
    seen = []
    manager = MagicMock()
    manager.get_flows.side_effect = lambda _id: seen.append(threading.current_thread()) or []
    monkeypatch.setattr(ip_correlation, "get_pcap_manager", lambda: manager)

    await ip_correlation.correlate_instance_visitors("i", "1", "a", "web", False)

    assert seen and seen[0] is not threading.main_thread()
