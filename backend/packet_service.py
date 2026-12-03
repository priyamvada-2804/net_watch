import threading

from backend.packet_monitor import (
    analyze_packet,
    get_packet_statistics
)

from scapy.all import sniff


# ============================================================
# NetWatch Packet Monitoring Service
# ============================================================

_packet_thread = None
_packet_service_running = False


# ============================================================
# Background Packet Capture
# ============================================================

def _capture_packets():

    global _packet_service_running

    try:

        sniff(
            prn=analyze_packet,
            store=False
        )

    except Exception as error:

        print(
            f"Packet monitor error: {error}"
        )

    finally:

        _packet_service_running = False


# ============================================================
# Start Packet Monitoring Service
# ============================================================

def start_packet_service():

    global _packet_thread
    global _packet_service_running

    # Prevent multiple packet-monitor threads
    if _packet_service_running:
        return

    _packet_service_running = True

    _packet_thread = threading.Thread(
        target=_capture_packets,
        daemon=True
    )

    _packet_thread.start()

    print(
        "NetWatch packet monitoring service started."
    )


# ============================================================
# Check Service Status
# ============================================================

def is_packet_service_running():

    return _packet_service_running


# ============================================================
# Get Current Packet Statistics
# ============================================================

def get_current_packet_statistics():

    return get_packet_statistics()