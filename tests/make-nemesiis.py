import sys
from scapy.all import Ether, IP, TCP, wrpcap


def packet_stream(client, server, sport, request, response):
    packets = []
    seq = 100
    ack = 500
    packets.append(Ether(src='02:00:00:00:00:01', dst='02:00:00:00:00:02') /
                   IP(src=client, dst=server) /
                   TCP(sport=sport, dport=80, flags='S', seq=seq, ack=0))
    packets.append(Ether(src='02:00:00:00:00:02', dst='02:00:00:00:00:01') /
                   IP(src=server, dst=client) /
                   TCP(sport=80, dport=sport, flags='SA', seq=ack, ack=seq + 1))
    packets.append(Ether(src='02:00:00:00:00:01', dst='02:00:00:00:00:02') /
                   IP(src=client, dst=server) /
                   TCP(sport=sport, dport=80, flags='A', seq=seq + 1, ack=ack + 1))
    packets.append(Ether(src='02:00:00:00:00:01', dst='02:00:00:00:00:02') /
                   IP(src=client, dst=server) /
                   TCP(sport=sport, dport=80, flags='PA', seq=seq + 1, ack=ack + 1) /
                   request)
    packets.append(Ether(src='02:00:00:00:00:02', dst='02:00:00:00:00:01') /
                   IP(src=server, dst=client) /
                   TCP(sport=80, dport=sport, flags='PA', seq=ack + 1,
                       ack=seq + 1 + len(request)) /
                   response)
    packets.append(Ether(src='02:00:00:00:00:01', dst='02:00:00:00:00:02') /
                   IP(src=client, dst=server) /
                   TCP(sport=sport, dport=80, flags='FA',
                       seq=seq + 1 + len(request), ack=ack + 1 + len(response)))
    packets.append(Ether(src='02:00:00:00:00:02', dst='02:00:00:00:00:01') /
                   IP(src=server, dst=client) /
                   TCP(sport=80, dport=sport, flags='FA',
                       seq=ack + 1 + len(response), ack=seq + 2 + len(request)))
    packets.append(Ether(src='02:00:00:00:00:01', dst='02:00:00:00:00:02') /
                   IP(src=client, dst=server) /
                   TCP(sport=sport, dport=80, flags='A',
                       seq=seq + 2 + len(request), ack=ack + 2 + len(response)))
    for index, packet in enumerate(packets):
        packet.time = 1795000000 + len(all_packets) / 100 + index / 100
    all_packets.extend(packets)


all_packets = []
server = '198.51.100.10'

path = '/:",1)/default.aspx'
packet_stream('192.0.2.40', server, 40040,
              ('GET ' + path + ' HTTP/1.1\r\nHost: example.test\r\n\r\n').encode(),
              b'HTTP/1.1 404 Not Found\r\n\r\n')

packet_stream('192.0.2.41', server, 40041,
              (b'GET /normal HTTP/1.1\r\nHost: example.test\r\n'
               b'X-VulTriggered: 1\r\nX-Marker: hackedhacked\r\n\r\n'),
              b'HTTP/1.1 200 OK\r\n\r\n')

for index, folder in enumerate(('0123456789abcdef', 'fedcba9876543210', 'a1b2c3d4e5f67890'), 1):
    path = '/.../.../.../Windows/WinSxS/%s_aspnet_webadmin_b03f5f7f11d50a3a/default.aspx' % folder
    packet_stream('192.0.2.42', server, 40050 + index,
                  ('GET ' + path + ' HTTP/1.1\r\nHost: example.test\r\n\r\n').encode(),
                  b'HTTP/1.1 404 Not Found\r\n\r\n')

packet_stream('192.0.2.43', server, 40043,
              (b'POST /normal HTTP/1.1\r\nHost: example.test\r\nContent-Type: text/plain\r\n'
               b'Content-Length: 70\r\n\r\n'
               b'Shared Sub New ... HttpContext.Current.Response.Write("test")'),
              b'HTTP/1.1 200 OK\r\n\r\n')

packet_stream('192.0.2.44', server, 40044,
              b'GET /o_Ab12Cd.txt HTTP/1.1\r\nHost: example.test\r\n\r\n',
              b'HTTP/1.1 200 OK\r\n\r\n')

packet_stream('192.0.2.45', server, 40045,
              ('GET /' + ('A' * 260) + ' HTTP/1.1\r\nHost: example.test\r\n\r\n').encode(),
              b'HTTP/1.1 404 Not Found\r\n\r\n')

wrpcap(sys.argv[1], all_packets)
