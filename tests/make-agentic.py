import sys
from scapy.all import Ether, IP, TCP, wrpcap

# Fixtures use documentation addresses except where a reported address is the point of the case.
packets = []
clock = [1795200000.0]


def stream(client, server, sport, chunks, dport=80, response=b'HTTP/1.1 204 No Content\r\n\r\n'):
    state = {'c': 100, 's': 500}

    def send(from_client, flags, data=b''):
        source, target = (client, server) if from_client else (server, client)
        ports = (sport, dport) if from_client else (dport, sport)
        mine, theirs = ('c', 's') if from_client else ('s', 'c')
        packet = (Ether(src='02:00:00:00:00:01' if from_client else '02:00:00:00:00:02',
                        dst='02:00:00:00:00:02' if from_client else '02:00:00:00:00:01') /
                  IP(src=source, dst=target) /
                  TCP(sport=ports[0], dport=ports[1], flags=flags, seq=state[mine], ack=0 if flags == 'S' else state[theirs]))
        if data:
            packet = packet / data
        clock[0] += 0.01
        packet.time = clock[0]
        packets.append(packet)
        state[mine] += len(data) + (1 if 'S' in flags or 'F' in flags else 0)

    send(True, 'S')
    send(False, 'SA')
    send(True, 'A')
    # Suricata drops data beyond the advertised window, so every segment is acknowledged.
    for chunk in chunks:
        send(True, 'PA', chunk)
        send(False, 'A')
    if response:
        send(False, 'PA', response)
        send(True, 'A')
    send(True, 'FA')
    send(False, 'FA')
    send(True, 'A')


def get(path, headers=''):
    return [('GET ' + path + ' HTTP/1.1\r\nHost: portal.example.test\r\n' + headers + '\r\n').encode()]


web = '198.51.100.70'
canary = 'deadbeefdeadbeefdeadbeef12'
body = 'username=' + canary + '&password=x'
cases = [
    ('192.0.2.1', get('/login', 'User-Agent: artex-auth-pentest\r\n')),
    ('192.0.2.2', get('/search?q=' + canary.upper())),
    # The canary split across two segments of the body.
    ('192.0.2.3', [('POST /api/session HTTP/1.1\r\nHost: portal.example.test\r\nContent-Type: application/x-www-form-urlencoded\r\n'
                    'Content-Length: %d\r\n\r\n' % len(body) + body[:20]).encode(), body[20:].encode()]),
    ('192.0.2.4', get('/api/user', 'X-Request-Id: ' + canary + '\r\n')),
    ('192.0.2.5', get('/Internal/Build?debug=1')),
    ('192.0.2.6', get('/hidden-admin/panel')),
    # Controls: a near-miss path, ordinary agents, and the canary without its last two characters.
    ('192.0.2.7', get('/internal/builds', 'User-Agent: curl/8.5.0\r\n')),
    ('192.0.2.8', get('/search?q=deadbeefdeadbeefdeadbeef', 'User-Agent: Mozilla/5.0\r\n')),
    ('192.0.2.9', get('/hidden-admin', 'User-Agent: Mozilla/5.0\r\n')),
]
for index, (client, chunks) in enumerate(cases):
    stream(client, web, 42000 + index, chunks)

# Reported addresses: outbound to one FBI-listed address, inbound from another, outbound to the Cairn node.
# Zeek finishes loading intel files only after replay has started, so an unlisted control connection and a
# pause of trace time come first; a connection seen before the load is never matched.
stream('198.51.100.74', '203.0.113.80', 42103, [], dport=443, response=b'')
clock[0] += 5
stream('198.51.100.74', '203.0.113.81', 42104, [], dport=443, response=b'')
clock[0] += 5
stream('198.51.100.71', '103.158.45.246', 42100, [], dport=443, response=b'')
stream('185.152.181.15', '198.51.100.72', 42101, [], dport=443, response=b'')
stream('198.51.100.73', '82.29.129.54', 42102, [], dport=443, response=b'')

wrpcap(sys.argv[1], packets)
