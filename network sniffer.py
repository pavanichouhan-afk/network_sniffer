from scapy.all import sniff
from scapy.layers.inet import IP, TCP, UDP, ICMP
from datetime import datetime
import sys

# Protocol Mapping Dictionary
PROTOCOLS = {
    1: "ICMP",
    6: "TCP",
    17: "UDP"
}

def packet_callback(packet):
    """
    Callback function to process and display detailed information 
    about each captured network packet.
    """
    # 1. Check if the packet contains an IP Layer
    if packet.haslayer(IP):
        ip_layer = packet[IP]
        
        print("\n" + "=" * 60)
        print(f"[+] Packet Captured at: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print("-" * 60)
        
        # Core Requirements: Display Source, Destination, Protocol & Length
        print(f"  Source IP       : {ip_layer.src}")
        print(f"  Destination IP  : {ip_layer.dst}")
        
        proto_num = ip_layer.proto
        proto_name = PROTOCOLS.get(proto_num, f"Unknown ({proto_num})")
        print(f"  Protocol        : {proto_name}")
        print(f"  Packet Length   : {len(packet)} bytes")
        print("-" * 60)

        # 2. Analyze Transport Layer (TCP / UDP / ICMP Structure)
        if packet.haslayer(TCP):
            tcp_layer = packet[TCP]
            print(f"  [TCP Layer Details]")
            print(f"    Source Port     : {tcp_layer.sport}")
            print(f"    Destination Port: {tcp_layer.dport}")
            print(f"    Sequence Number : {tcp_layer.seq}")
            print(f"    Acknowledgment  : {tcp_layer.ack}")
            
        elif packet.haslayer(UDP):
            udp_layer = packet[UDP]
            print(f"  [UDP Layer Details]")
            print(f"    Source Port     : {udp_layer.sport}")
            print(f"    Destination Port: {udp_layer.dport}")
            
        elif packet.haslayer(ICMP):
            icmp_layer = packet[ICMP]
            print(f"  [ICMP Layer Details]")
            print(f"    Type            : {icmp_layer.type}")
            print(f"    Code            : {icmp_layer.code}")

        print("-" * 60)

        # 3. Core Requirement: Extract and Display Payload
        if packet.haslayer('Raw'):
            payload = packet['Raw'].load
            print("  [Payload Data]")
            
            # Attempt to decode text payload nicely
            try:
                decoded_payload = payload.decode('utf-8', errors='ignore').strip()
                if decoded_payload:
                    # Clean up unprintable characters for cleaner display
                    clean_payload = "".join(ch if 32 <= ord(ch) <= 126 or ch in "\n\r" else "." for ch in decoded_payload)
                    print(f"    Text (First 200 chars):\n{clean_payload[:200]}")
                else:
                    print("    Text            : [Empty or unreadable strings]")
            except Exception:
                print("    Text            : [Could not decode as text]")
            
            # Always show a snippet of the Hex format for security completeness
            print(f"    Hex (First 50 bytes)  : {payload.hex()[:100]}")
        else:
            print("  [Payload Data]  : No explicit Raw payload layer detected.")

        print("-" * 60)
        print(f"  Summary         : {packet.summary()}")
        print("=" * 60)


def main():
    print("=" * 65)
    print("         CODEALPHA CYBER SECURITY TASK 1 NETWORK SNIFFER ")
    print("=" * 65)
    print("[*] Initializing packet capture...")
    print("[*] Target layers: IP, TCP, UDP, ICMP")
    print("[*] Press Ctrl+C to stop sniffing and terminate safely.")
    print("=" * 65)

    try:
        # count=5 stops the sniffer automatically after 5 packets
        # filter="tcp" ignores background UDP/DNS noise and only shows TCP connections
        sniff(prn=packet_callback, filter="tcp", store=0, count=5)
        
        print("\n" + "=" * 65)
        print("[+] Demonstration capture complete! 5/5 packets analyzed.")
        print("=" * 65)
        
    except KeyboardInterrupt:
        print("\n\n[!] Sniffing stopped by user.")
    except PermissionError:
        print("\n[!] Error: Root/Administrator privileges required.")

if __name__ == "__main__":
    main()