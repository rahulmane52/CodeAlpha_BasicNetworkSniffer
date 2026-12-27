from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw, DNS, DNSQR
from datetime import datetime

packet_count = 0
LOG_FILE = "packet_log.txt"

protocol_counts = {
    "TCP": 0,
    "UDP": 0,
    "ICMP": 0,
    "OTHER": 0
}


def decode_name(value):
    if isinstance(value, bytes):
        return value.decode(errors="ignore").rstrip(".")
    return str(value).rstrip(".")


def analyze_dns(packet):
    dns_query = "No DNS Query"
    dns_response = "No DNS Response"

    if DNS not in packet:
        return dns_query, dns_response

    dns_layer = packet[DNS]

    if dns_layer.qd is not None and DNSQR in packet:
        dns_query = decode_name(packet[DNSQR].qname)

    if dns_layer.qr == 1:
        answers = []
        record = dns_layer.an

        for _ in range(int(dns_layer.ancount)):
            if not hasattr(record, "rrname"):
                break

            record_name = decode_name(record.rrname)
            record_type = record.type
            record_data = record.rdata

            if record_type == 1:
                answers.append(
                    f"{record_name} -> {record_data} (A)"
                )

            elif record_type == 28:
                answers.append(
                    f"{record_name} -> {record_data} (AAAA)"
                )

            elif record_type == 5:
                answers.append(
                    f"{record_name} -> {decode_name(record_data)} (CNAME)"
                )

            else:
                answers.append(
                    f"{record_name} -> {record_data} (Type {record_type})"
                )

            record = record.payload

        if answers:
            dns_response = "; ".join(answers)
        elif dns_layer.ancount == 0:
            dns_response = "No DNS Answer Records"
        else:
            dns_response = "DNS Answer Could Not Be Decoded"

    return dns_query, dns_response


def analyze_packet(packet):
    global packet_count

    if IP not in packet:
        return

    packet_count += 1

    source_ip = packet[IP].src
    destination_ip = packet[IP].dst

    source_port = "-"
    destination_port = "-"

    if TCP in packet:
        protocol = "TCP"
        source_port = packet[TCP].sport
        destination_port = packet[TCP].dport

    elif UDP in packet:
        protocol = "UDP"
        source_port = packet[UDP].sport
        destination_port = packet[UDP].dport

    elif ICMP in packet:
        protocol = "ICMP"

    else:
        protocol = "OTHER"

    protocol_counts[protocol] += 1

    timestamp = datetime.now().strftime(
        "%Y-%m-%d %H:%M:%S"
    )

    dns_query, dns_response = analyze_dns(packet)

    payload_info = "No Raw Payload"

    if Raw in packet:
        payload = bytes(packet[Raw].load)
        payload_info = payload[:32].hex(" ")

    details = (
        f"\n{'=' * 55}\n"
        f"Timestamp         : {timestamp}\n"
        f"Packet Number     : {packet_count}\n"
        f"Source IP         : {source_ip}\n"
        f"Destination IP    : {destination_ip}\n"
        f"Protocol          : {protocol}\n"
        f"Source Port       : {source_port}\n"
        f"Destination Port  : {destination_port}\n"
        f"DNS Query         : {dns_query}\n"
        f"DNS Response      : {dns_response}\n"
        f"Payload Preview   : {payload_info}\n"
    )

    print(details)

    with open(LOG_FILE, "a") as log:
        log.write(details)


def show_statistics():
    print("\n" + "=" * 55)
    print("             PACKET STATISTICS")
    print("=" * 55)
    print(f"Total Packets : {packet_count}")
    print(f"TCP Packets   : {protocol_counts['TCP']}")
    print(f"UDP Packets   : {protocol_counts['UDP']}")
    print(f"ICMP Packets  : {protocol_counts['ICMP']}")
    print(f"Other Packets : {protocol_counts['OTHER']}")
    print("=" * 55)


def start_sniffer():
    print("=" * 55)
    print("       CODEALPHA BASIC NETWORK SNIFFER")
    print("=" * 55)
    print("Interface : eth0")
    print("Status    : Capturing Packets...")
    print("Log File  : packet_log.txt")
    print("Press CTRL + C to stop.")
    print("=" * 55)

    try:
        sniff(
            iface="eth0",
            filter="ip",
            prn=analyze_packet,
            store=False
        )

    except KeyboardInterrupt:
        print("\nPacket Capture Stopped.")

    except Exception as error:
        print(f"\nError: {error}")

    finally:
        show_statistics()


if __name__ == "__main__":
    start_sniffer()
