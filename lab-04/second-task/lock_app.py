import socket
import zlib

KEY = bytes.fromhex("077487662556ba33f99edc")
COMMAND_HANDLE = 0x0043


def build_frame(op: int, counter: int, challenge: bytes) -> bytes:
    counter_bytes = counter.to_bytes(2, "little")
    plaintext = bytes([op]) + counter_bytes + challenge          # 7 bytes
    crc = zlib.crc32(plaintext) & 0xFFFFFFFF
    plaintext += crc.to_bytes(4, "little")                       # 11 bytes total
    return bytes(a ^ b for a, b in zip(plaintext, KEY))          # XOR encryption


def next_counter(last=[60000]):
    last[0] += 1
    return last[0]


def handle_connection(conn):
    f = conn.makefile("rwb")

    line = f.readline().decode().strip()
    print("received:", line)
    _, handle_str, challenge_hex = line.split()
    challenge = bytes.fromhex(challenge_hex)

    counter = next_counter()
    frame = build_frame(0x01, counter, challenge)

    reply = f"WRITE 0x{COMMAND_HANDLE:04x} {frame.hex()}\n"
    f.write(reply.encode())
    f.flush()
    print("sent: ", reply.strip())

    status_line = f.readline().decode().strip()
    print("status: ", status_line)


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", 9101))
    s.listen()
    print("listening on 9101/tcp...")
    while True:
        conn, addr = s.accept()
        print("connection from", addr)
        with conn:
            handle_connection(conn)


if __name__ == "__main__":
    main()