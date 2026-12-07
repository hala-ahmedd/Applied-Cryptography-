import base64
import binascii
import json
import hashlib
import time

import aes_gcm
import pki

MAX_PACKET = 65000
MAX_MESSAGES_PER_SESSION = 2 ** 32


def key_fingerprint(key):
    return hashlib.sha256(key).hexdigest()[:16]


def _reject_duplicate_fields(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("Duplicate JSON field: " + key)
        obj[key] = value
    return obj


def read_json_bytes(data):
    obj = json.loads(data.decode("utf-8"), object_pairs_hook=_reject_duplicate_fields)
    if not isinstance(obj, dict):
        raise ValueError("Expected JSON object.")
    return obj


def read_exactly(sock, size, deadline):
    data = bytearray()
    while len(data) < size:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("Packet was not received within 5 seconds.")
        sock.settimeout(remaining)
        part = sock.recv(size - len(data))
        if not part:
            raise ConnectionError("Connection closed before complete data was received.")
        data.extend(part)
    return bytes(data)


def send_packet(sock, packet):
    data = pki.canonical(packet)
    if len(data) > MAX_PACKET:
        raise ValueError("Outgoing packet too large.")
    sock.sendall(len(data).to_bytes(4, "big") + data)


def receive_packet(sock):
    deadline = time.monotonic() + 5
    previous_timeout = sock.gettimeout()
    try:
        count = int.from_bytes(read_exactly(sock, 4, deadline), "big")
        if count < 2 or count > MAX_PACKET:
            raise ValueError("Invalid packet size.")
        return read_json_bytes(read_exactly(sock, count, deadline))
    finally:
        sock.settimeout(previous_timeout)


def b64encode(value):
    return base64.b64encode(value).decode("ascii")


def b64decode(value):
    if not isinstance(value, str):
        raise ValueError("Invalid base64 field.")
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("Invalid base64 encoding.") from exc


class SecureSession:
    def __init__(self, send_key, receive_key, send_direction, receive_direction,
                 transcript_hash, epoch=0, server_public=None):
        self.send_key = send_key
        self.receive_key = receive_key
        self.send_direction = send_direction
        self.receive_direction = receive_direction
        self.transcript_hash = transcript_hash
        self.epoch = epoch
        self.server_public = server_public
        self.send_sequence = 0
        self.receive_sequence = 0
        self.transactions_since_rekey = 0

    def _aad(self, direction, sequence):
        return (b"M3M4-v1|" + str(self.epoch).encode("ascii") + b"|" +
                direction.encode("ascii") + b"|" + self.transcript_hash +
                sequence.to_bytes(8, "big"))

    def send(self, sock, payload):
        if self.send_sequence >= MAX_MESSAGES_PER_SESSION:
            raise ValueError("Session sequence exhausted: rekey or reconnect.")
        seq = self.send_sequence
        nonce = seq.to_bytes(12, "big")
        plaintext = pki.canonical(payload)
        _, ciphertext, tag = aes_gcm.encrypt(
            self.send_key, plaintext, self._aad(self.send_direction, seq), nonce
        )
        send_packet(sock, {"type": "secure", "seq": seq,
                           "ciphertext": b64encode(ciphertext), "tag": b64encode(tag)})
        self.send_sequence += 1

    def receive(self, sock):
        packet = receive_packet(sock)
        if packet.get("type") != "secure" or type(packet.get("seq")) is not int:
            raise ValueError("Expected authenticated session packet.")
        seq = packet["seq"]
        if seq != self.receive_sequence or seq >= MAX_MESSAGES_PER_SESSION:
            raise ValueError("Wrong or replayed sequence number.")
        plaintext = aes_gcm.decrypt(
            self.receive_key, seq.to_bytes(12, "big"),
            b64decode(packet["ciphertext"]), b64decode(packet["tag"]),
            self._aad(self.receive_direction, seq)
        )
        payload = read_json_bytes(plaintext)
        self.receive_sequence += 1
        return payload
