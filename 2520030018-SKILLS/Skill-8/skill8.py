import hashlib
import json
import select
import socket
import time
from pathlib import Path


class Checkpoints:
    def __init__(self, directory):
        self.directory = directory

    def wait(self, name):
        (self.directory / f'{name}.ready').touch()
        deadline = time.monotonic() + 30
        while not (self.directory / f'{name}.continue').exists():
            if time.monotonic() > deadline:
                raise TimeoutError(f'Capture checkpoint {name}')
            time.sleep(0.025)


def drain_test(label, edge_triggered, drain_all, size):
    reader, writer = socket.socketpair()
    with reader, writer, select.epoll() as poll:
        reader.setblocking(False)
        payload = bytes(range(size))
        writer.sendall(payload)
        flags = select.EPOLLIN | (select.EPOLLET if edge_triggered else 0)
        poll.register(reader, flags)
        received = bytearray()
        events = 0
        start = time.monotonic()
        while len(received) < size:
            if not poll.poll(0.5):
                break
            events += 1
            while True:
                try:
                    data = reader.recv(16)
                except BlockingIOError:
                    break
                if not data:
                    break
                received.extend(data)
                if not drain_all:
                    break
        elapsed = time.monotonic() - start
        integrity = bytes(received) == payload[:len(received)]
        complete = len(received) == size and integrity
        print(f'{label:21} {size:4}  {len(received):4}  {events:6}  '
              f'{elapsed:6.3f}s  {"PASS" if complete else "STALL"}')
        return {'label': label, 'sent': size, 'received': len(received),
                'events': events, 'elapsed_seconds': elapsed,
                'complete': complete, 'integrity': integrity}


def backpressure(checkpoints):
    high, low = 64 * 1024, 16 * 1024
    payload = bytes(range(256)) * 2048
    client, server = socket.socketpair()
    pending = bytearray()
    echoed = bytearray()
    sent = consumed = peak = pauses = resumes = 0
    paused = False
    start = time.monotonic()
    next_read = start + 0.15
    with client, server, select.epoll() as poll:
        for sock in (client, server):
            sock.setblocking(False)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 8192)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8192)
            poll.register(sock, 0)
        while len(echoed) < len(payload):
            now = time.monotonic()
            if now - start > 25:
                raise TimeoutError('Echo did not finish')
            client_mask = select.EPOLLOUT if sent < len(payload) else 0
            if now >= next_read:
                client_mask |= select.EPOLLIN
            server_mask = select.EPOLLIN if not paused else 0
            if pending:
                server_mask |= select.EPOLLOUT
            poll.modify(client, client_mask)
            poll.modify(server, server_mask)
            for fd, flags in poll.poll(0.01):
                if fd == client.fileno():
                    try:
                        if flags & select.EPOLLOUT and sent < len(payload):
                            sent += client.send(payload[sent:sent + 4096])
                        if flags & select.EPOLLIN:
                            echoed.extend(client.recv(4096))
                            next_read = time.monotonic() + 0.012
                    except BlockingIOError:
                        pass
                else:
                    try:
                        if flags & select.EPOLLIN and not paused:
                            data = server.recv(min(4096, high - len(pending)))
                            pending.extend(data)
                            consumed += len(data)
                            peak = max(peak, len(pending))
                            if len(pending) >= high:
                                paused = True
                                pauses += 1
                                print(f'PAUSE  #{pauses:02d} queue={len(pending):5} B  '
                                      f'echoed={len(echoed):6} B  EPOLLIN disabled')
                                if pauses == 1:
                                    checkpoints.wait('pressure_live')
                        if flags & select.EPOLLOUT and pending:
                            del pending[:server.send(pending)]
                            if paused and len(pending) <= low:
                                paused = False
                                resumes += 1
                                print(f'RESUME #{resumes:02d} queue={len(pending):5} B  '
                                      f'echoed={len(echoed):6} B  EPOLLIN enabled')
                    except BlockingIOError:
                        pass
    integrity = bytes(echoed) == payload
    assert sent == consumed == len(echoed) == len(payload)
    assert pauses > 0 and resumes > 0 and peak <= high and integrity
    print('\nBackpressure results')
    print(f'Client sent:       {sent:7,} bytes')
    print(f'Server received:   {consumed:7,} bytes')
    print(f'Client echoed:     {len(echoed):7,} bytes')
    print(f'Peak app queue:     {peak:7,} bytes')
    print(f'Pause/resume cycles: {pauses}/{resumes}')
    print(f'Payload SHA256: {hashlib.sha256(echoed).hexdigest()}')
    print(f'Byte-for-byte check: {"PASS" if integrity else "FAIL"}')
    return {'sent': sent, 'received': consumed, 'echoed': len(echoed),
            'peak': peak, 'pauses': pauses, 'resumes': resumes, 'integrity': integrity,
            'high': high, 'low': low, 'sha256': hashlib.sha256(echoed).hexdigest()}


def main():
    directory = Path(__file__).resolve().parent
    checkpoints = Checkpoints(directory)
    print('\nCNNP SKILL 8   |   Roll No. 2520030018')
    print('Experiment 1: epoll level-triggered vs edge-triggered')
    print('Mode                  Sent  Read  Events  Time     Result')
    tests = [drain_test('ET basic', True, False, 8),
             drain_test('ET read-once fault', True, False, 64),
             drain_test('LT read-once', False, False, 64),
             drain_test('ET drain to EAGAIN', True, True, 64)]
    assert tests[0]['complete'] and tests[1]['received'] == 16
    assert tests[2]['complete'] and tests[3]['complete']
    print('\nObserved: one ET readiness event, 48 bytes left unread.')
    print('LT and ET drain both recovered all 64 bytes.')
    checkpoints.wait('drain')
    print('\nExperiment 2: backpressure with a slow consumer')
    print('512 KiB payload | high=65,536 B | low=16,384 B | read=4,096 B')
    result = backpressure(checkpoints)
    (directory / 'result.json').write_text(json.dumps({'drain': tests, 'backpressure': result}, indent=2))
    print('\nAll Skill 8 checks passed.')
    checkpoints.wait('complete')


if __name__ == '__main__':
    main()
