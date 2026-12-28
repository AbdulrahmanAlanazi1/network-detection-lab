"""Receives the simulated beacons (HTTP) and the simulated DNS data.

It stands in for an attacker's server, but it is harmless: it reads what it is
sent, throws it away, and gives the same short answer every time.
"""

import argparse
import socketserver
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DNS_HEADER_SIZE = 12
MAX_BODY = 65536
ANSWER_ADDRESS = bytes([192, 0, 2, 1])  # reserved for documentation, never real


class WebHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 30  # close idle connections

    def reply(self, status, body):
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self.reply(200, b"ok\n")

    def do_POST(self):
        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            length = -1
        if not 0 <= length <= MAX_BODY:
            self.close_connection = True
            self.reply(400, b"bad request\n")
            return
        self.rfile.read(length)  # read and discard
        self.reply(200, b"ok\n")


def question_end(packet):
    """Return where the first DNS question ends, or None if it is malformed."""
    position = DNS_HEADER_SIZE
    while position < len(packet):
        size = packet[position]
        if size > 63:  # a label is at most 63 bytes; questions are not compressed
            return None
        position += 1 + size
        if size == 0:
            end = position + 4  # two bytes of type, two bytes of class
            return end if end <= len(packet) else None
    return None


def dns_answer(packet):
    """Build a reply that gives every A question the same fake address."""
    end = question_end(packet)
    if end is None:
        return None
    is_address_question = packet[end - 4 : end] == b"\x00\x01\x00\x01"
    header = packet[:2]  # same id as the question
    header += b"\x84\x00"  # this is a response, and we are the authority
    header += b"\x00\x01"  # one question
    header += b"\x00\x01" if is_address_question else b"\x00\x00"  # answers
    header += b"\x00\x00\x00\x00"  # no authority or additional records
    reply = header + packet[DNS_HEADER_SIZE:end]
    if is_address_question:
        reply += b"\xc0\x0c"  # "the name at byte 12", which is the question
        reply += b"\x00\x01\x00\x01"  # type A, class IN
        reply += b"\x00\x00\x00\x00"  # do not cache
        reply += b"\x00\x04" + ANSWER_ADDRESS
    return reply


class DnsHandler(socketserver.BaseRequestHandler):
    def handle(self):
        packet, connection = self.request
        reply = dns_answer(packet)
        if reply:
            connection.sendto(reply, self.client_address)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--address", required=True, help="address to listen on")
    args = parser.parse_args()
    dns = socketserver.ThreadingUDPServer((args.address, 53), DnsHandler)
    threading.Thread(target=dns.serve_forever, daemon=True).start()
    ThreadingHTTPServer((args.address, 80), WebHandler).serve_forever()


if __name__ == "__main__":
    main()
