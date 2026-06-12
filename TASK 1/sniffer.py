import socket
import struct

# Create raw socket
sniffer = socket.socket(
    socket.AF_INET,
    socket.SOCK_RAW,
    socket.IPPROTO_IP
)

# Bind to local IP
host = socket.gethostbyname(socket.gethostname())
sniffer.bind((host, 0))

# Include IP headers
sniffer.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)

# Enable promiscuous mode (Windows)
sniffer.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)

print("Network Sniffer Started...\n")

try:
    while True:
        raw_data, addr = sniffer.recvfrom(65535)

        # Extract IP Header
        ip_header = raw_data[:20]

        iph = struct.unpack('!BBHHHBBH4s4s', ip_header)

        version_ihl = iph[0]
        version = version_ihl >> 4
        ihl = version_ihl & 0xF

        ttl = iph[5]
        protocol = iph[6]

        src_ip = socket.inet_ntoa(iph[8])
        dst_ip = socket.inet_ntoa(iph[9])

        print("=" * 60)
        print(f"Version      : {version}")
        print(f"TTL          : {ttl}")
        print(f"Protocol     : {protocol}")
        print(f"Source IP    : {src_ip}")
        print(f"Destination  : {dst_ip}")
        print(f"Packet Size  : {len(raw_data)} bytes")

except KeyboardInterrupt:
    print("\nStopping Sniffer...")

    # Disable promiscuous mode
    sniffer.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)
