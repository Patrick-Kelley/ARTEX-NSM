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

for index, folder in enumerate(('0123456789abcdef', 'fedcba9876543210',
                                'a1b2c3d4e5f67890', '0011223344556677'), 1):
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

packet_stream('192.0.2.46', server, 40046,
              (b'GET /%2e%2e%2e%2f%u201d%u2028Shared%20Sub%20New HTTP/1.1\r\n'
               b'Host: example.test\r\n\r\n'),
              b'HTTP/1.1 404 Not Found\r\n\r\n')

packet_stream('192.0.2.47', server, 40047,
              (b'GET /%252e%252e%252e%252f%25u201c%25u2028%23End%20ExternalSource HTTP/1.1\r\n'
               b'Host: example.test\r\n\r\n'),
              b'HTTP/1.1 400 Bad Request\r\n\r\n')

packet_stream('192.0.2.48', server, 40048,
              b'GET /foo/(X(A))/..?x=1 HTTP/1.1\r\nHost: example.test\r\n\r\n',
              b'HTTP/1.1 404 Not Found\r\n\r\n')

packet_stream('192.0.2.49', server, 40049,
              (b'GET /normal?x=/%2e%2e%2e%2f%u201d%u2028Shared%20Sub%20New HTTP/1.1\r\n'
               b'Host: example.test\r\n\r\n'),
              b'HTTP/1.1 200 OK\r\n\r\n')

packet_stream('192.0.2.50', server, 40050,
              b'GET /%252525252e%252525252e/ HTTP/1.1\r\nHost: example.test\r\n\r\n',
              b'HTTP/1.1 404 Not Found\r\n\r\n')

packet_stream('192.0.2.51', server, 40051,
              b'GET /.../.../.../%u201d HTTP/1.1\r\nHost: example.test\r\n\r\n',
              b'HTTP/1.1 400 Bad Request\r\n\r\n')

path = '/.../.../.../\u201d\u2028Shared Sub New'
packet_stream('192.0.2.52', server, 40052,
              ('GET ' + path + ' HTTP/1.1\r\nHost: example.test\r\n\r\n').encode(),
              b'HTTP/1.1 404 Not Found\r\n\r\n')

packet_stream('192.0.2.53', server, 40053,
              b'GET /foo%2f%28X%28A%29%29%2f%2e%2e?x=1 HTTP/1.1\r\nHost: example.test\r\n\r\n',
              b'HTTP/1.1 404 Not Found\r\n\r\n')

requests = b''.join(
    (b'GET /normal HTTP/1.1\r\nHost: example.test\r\n' +
     (b'X-VulTriggered: 1\r\n' if index == 3 else b'') +
     b'\r\n')
    for index in range(4)
)
responses = b'HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n' * 4
packet_stream('192.0.2.54', server, 40054, requests, responses)

packet_stream('192.0.2.55', server, 40055,
              b'POST /check HTTP/1.1\r\nHost: example.test\r\nContent-Length: 21\r\n\r\nNEMESIIS-RCE:deadbeef',
              b'HTTP/1.1 404 Not Found\r\n\r\n')

wrpcap(sys.argv[1], all_packets)
