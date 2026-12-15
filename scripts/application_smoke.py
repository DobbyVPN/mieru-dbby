"""Exchange authenticated application bytes through the packaged SOCKS client."""
import hashlib
import socket
import struct
import threading


def receive(conn, length):
    data = b''
    while len(data) < length:
        part = conn.recv(length-len(data))
        if not part:
            raise RuntimeError('Unexpected EOF during application smoke')
        data += part
    return data


def main():
    challenge = b'packaged application challenge\x00\xff' * 257
    response = hashlib.sha256(challenge).digest()
    errors = []
    with socket.socket() as destination:
        destination.bind(('127.0.0.1', 0))
        destination.listen(1)
        destination.settimeout(10)
        def serve():
            try:
                with destination.accept()[0] as peer:
                    peer.settimeout(10)
                    if receive(peer, len(challenge)) != challenge:
                        raise RuntimeError('Destination challenge mismatch')
                    peer.sendall(response)
            except Exception as error:
                errors.append(error)
        worker = threading.Thread(target=serve)
        worker.start()
        try:
            with socket.create_connection(('127.0.0.1', 1080), timeout=10) as client:
                client.sendall(b'\x05\x01\x00')
                assert receive(client, 2) == b'\x05\x00'
                client.sendall(b'\x05\x01\x00\x01\x7f\x00\x00\x01' + struct.pack('!H', destination.getsockname()[1]))
                header = receive(client, 4)
                assert header[:3] == b'\x05\x00\x00'
                size = {1: 4, 4: 16}.get(header[3])
                if header[3] == 3:
                    size = receive(client, 1)[0]
                assert size is not None
                receive(client, size+2)
                client.sendall(challenge)
                assert receive(client, len(response)) == response
        finally:
            worker.join(timeout=12)
        if worker.is_alive() or errors:
            raise RuntimeError(f'Destination worker failed: {errors}')


if __name__ == '__main__':
    main()
