import time
import psutil


_previous = None


def get_bandwidth():
    global _previous

    current = psutil.net_io_counters()
    current_time = time.monotonic()

    if _previous is None:
        _previous = {
            "bytes_sent": current.bytes_sent,
            "bytes_recv": current.bytes_recv,
            "time": current_time
        }

        return {
            "upload_mbps": 0.0,
            "download_mbps": 0.0
        }

    elapsed = current_time - _previous["time"]

    if elapsed <= 0:
        elapsed = 1

    sent_difference = current.bytes_sent - _previous["bytes_sent"]
    recv_difference = current.bytes_recv - _previous["bytes_recv"]

    upload_mbps = (sent_difference * 8) / elapsed / 1_000_000
    download_mbps = (recv_difference * 8) / elapsed / 1_000_000

    _previous = {
        "bytes_sent": current.bytes_sent,
        "bytes_recv": current.bytes_recv,
        "time": current_time
    }

    return {
        "upload_mbps": round(upload_mbps, 2),
        "download_mbps": round(download_mbps, 2)
    }


if __name__ == "__main__":
    print("Bandwidth monitor test")
    print("----------------------")

    print("First reading:")
    print(get_bandwidth())

    time.sleep(2)

    print("Second reading:")
    print(get_bandwidth())