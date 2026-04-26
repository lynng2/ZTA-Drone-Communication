import socket
import json
import time
import hmac
import hashlib

ESP32_IP = "192.168.4.1"
PORT = 5000


SECRET_KEY = b"67320129794202919192356480627178"

def build_message(command: str, timestamp: int, sequence: int) -> bytes:
    return f"{command}|{timestamp}|{sequence}".encode()

def make_packet(command: str, sequence: int) -> dict:
    timestamp = int(time.time())
    message = build_message(command, timestamp, sequence)

    mac = hmac.new(SECRET_KEY, message, hashlib.sha256).hexdigest()

    return {
        "command": command,
        "timestamp": timestamp,
        "sequence": sequence,
        "mac": mac,
    }

def send_packet(packet: dict) -> None:
    data = json.dumps(packet).encode()

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.connect((ESP32_IP, PORT))
    sock.sendall(data)
    sock.close()

if __name__ == "__main__":
    pkt = make_packet("LED_ON", 1)
    print("Sending:", pkt)
    send_packet(pkt)