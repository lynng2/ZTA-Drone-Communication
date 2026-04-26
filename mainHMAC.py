import network
import socket
import json
import time
import hashlib
import binascii
from machine import Pin

SSID = "ESP32_GCS"
PASSWORD = "12345678"
PORT = 5000

SECRET_KEY = b"67320129794202919192356480627177"
MAX_TIME_SKEW = 10  # seconds
last_sequence = -1

led = Pin(2, Pin.OUT)


def flash_accept():
    for _ in range(2):
        led.on()
        time.sleep(0.2)
        led.off()
        time.sleep(0.2)


def flash_reject():
    led.on()
    time.sleep(0.4)
    led.off()
    time.sleep(0.2)


def xor_bytes(data, value):
    out = bytearray(len(data))
    for i in range(len(data)):
        out[i] = data[i] ^ value
    return bytes(out)


def hmac_sha256(key: bytes, msg: bytes) -> bytes:
    # SHA-256 block size is 64 bytes.
    block_size = 64

    if len(key) > block_size:
        key = hashlib.sha256(key).digest()

    if len(key) < block_size:
        key = key + b"\x00" * (block_size - len(key))

    o_key_pad = xor_bytes(key, 0x5C)
    i_key_pad = xor_bytes(key, 0x36)

    inner = hashlib.sha256(i_key_pad + msg).digest()
    outer = hashlib.sha256(o_key_pad + inner).digest()
    return outer


def compare_digest(a: bytes, b: bytes) -> bool:
    if len(a) != len(b):
        return False

    result = 0
    for x, y in zip(a, b):
        result |= x ^ y
    return result == 0


def build_message(command, timestamp, sequence):
    return "{}|{}|{}".format(command, timestamp, sequence).encode()


def verify_packet(packet) -> bool:
    global last_sequence

    try:
        command = packet["command"]
        timestamp = int(packet["timestamp"])
        sequence = int(packet["sequence"])
        provided_mac_hex = packet["mac"]
    except (KeyError, ValueError, TypeError):
        print("Packet missing or invalid fields")
        return False

    #now = int(time.time())

    #if abs(now - timestamp) > MAX_TIME_SKEW:
    #    print("Rejected: stale timestamp")
    #    return False

    if sequence <= last_sequence:
        print("Rejected: replayed or out-of-order sequence")
        return False

    message = build_message(command, timestamp, sequence)
    expected_mac = hmac_sha256(SECRET_KEY, message)

    try:
        provided_mac = binascii.unhexlify(provided_mac_hex)
    except Exception:
        print("Rejected: invalid MAC encoding")
        return False

    if not compare_digest(expected_mac, provided_mac):
        print("Rejected: bad MAC")
        return False

    last_sequence = sequence
    return True


def start_ap():
    ap = network.WLAN(network.AP_IF)
    ap.active(True)
    ap.config(essid=SSID, password=PASSWORD)

    while not ap.active():
        time.sleep(0.1)

    print("AP started")
    print("IP:", ap.ifconfig()[0])


def handle_client(client):
    try:
        data = client.recv(1024)
        if not data:
            return

        try:
            raw = data.decode('utf-8')
        except:
            print("Received (raw bytes):", data.hex())
            flash_reject()
            return
        print("Received:", raw)

        try:
            packet = json.loads(raw)
        except Exception:
            print("Rejected: bad JSON")
            flash_reject()
            return

        if verify_packet(packet):
            print("Accepted command:", packet["command"])
            flash_accept()
        else:
            flash_reject()

    except Exception as e:
        print("Error:", e)
        flash_reject()
    finally:
        client.close()


def main():
    start_ap()

    addr = socket.getaddrinfo("0.0.0.0", PORT)[0][-1]
    server = socket.socket()
    server.bind(addr)
    server.listen(1)

    print("Listening on port", PORT)

    while True:
        client, addr = server.accept()
        print("Client connected from", addr)
        handle_client(client)


main()