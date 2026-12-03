from scapy.all import sniff, IP, TCP, UDP, ICMP


def count_protocols(packet_count=20):

    counts = {
        "TCP": 0,
        "UDP": 0,
        "ICMP": 0,
        "OTHER": 0
    }

    def process_packet(packet):

        if not packet.haslayer(IP):
            counts["OTHER"] += 1
            return

        if packet.haslayer(TCP):
            counts["TCP"] += 1

        elif packet.haslayer(UDP):
            counts["UDP"] += 1

        elif packet.haslayer(ICMP):
            counts["ICMP"] += 1

        else:
            counts["OTHER"] += 1

    sniff(
        count=packet_count,
        prn=process_packet,
        store=False
    )

    return counts


if __name__ == "__main__":

    print("Capturing 20 packets...")

    result = count_protocols(20)

    print()
    print("Protocol Counts")
    print("----------------")
    print("TCP   :", result["TCP"])
    print("UDP   :", result["UDP"])
    print("ICMP  :", result["ICMP"])
    print("OTHER :", result["OTHER"])