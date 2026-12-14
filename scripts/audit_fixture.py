#!/usr/bin/env python3
"""Local synthetic fixtures for manual Home Audit proof runs.

Stdlib only. Binds one explicit address and serves only the routes used by the
curated checks and fingerprint probes. It is not a general-purpose service.
"""
import os
import socket
import ssl
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HIKVISION_INFO = (
    "<DeviceInfo><deviceName>Crucible Fixture</deviceName>"
    "<deviceID>fixture</deviceID><model>DS-2CD2032-I</model>"
    "<serialNumber>FIXTURE-SERIAL</serialNumber><firmwareVersion>V5.4.0</firmwareVersion>"
    "</DeviceInfo>"
)
HIKVISION_HOME = (
    "<html><head><title>Hikvision Camera</title></head>"
    "<body><h1>Hikvision camera fixture</h1></body></html>"
)
ANPVIZ_HOME = (
    "<html><head><title>Anpviz IPC-D250 Camera</title></head>"
    "<body><h1>Anpviz camera fixture</h1></body></html>"
)
ANPVIZ_CONFIG = (
    '<?xml version="1.0"?><Config><User><Name>admin</Name>'
    "<EncryptPwd>FIXTUREENCRYPTED</EncryptPwd></User></Config>"
)
ROUTER_HOME = (
    "<html><head><title>Demo Router</title></head>"
    "<body><h1>Demo gateway fixture</h1></body></html>"
)
ONVIF_DEVICE_INFO = """<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">
<s:Body xmlns:tds="http://www.onvif.org/ver10/device/wsdl">
<tds:GetDeviceInformationResponse>
<tds:Manufacturer>Anpviz</tds:Manufacturer>
<tds:Model>IPC-D250</tds:Model>
<tds:FirmwareVersion>V3.2.2.2</tds:FirmwareVersion>
<tds:SerialNumber>FIXTURE-SERIAL-0001</tds:SerialNumber>
<tds:HardwareId>1.0</tds:HardwareId>
</tds:GetDeviceInformationResponse>
</s:Body></s:Envelope>"""


def make_handler(mode, host, port):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = (
            "gSOAP/2.8"
            if mode == "anpviz"
            else "DemoRouter/1.0"
            if mode == "router"
            else "App-webs/"
        )
        sys_version = ""

        def send_body(self, status, content_type, body, extra=None):
            data = body.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Connection", "close")
            for name, value in (extra or {}).items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(data)

        def delay_response(self):
            delay = int(os.environ.get("CRUCIBLE_FIXTURE_DELAY_MS", "0") or "0")
            if delay > 0:
                time.sleep(min(delay, 10000) / 1000.0)

        def do_GET(self):
            self.delay_response()
            if self.path in ("/", "/index.html") and mode in ("anpviz", "router"):
                self.send_body(
                    200,
                    "text/html",
                    ANPVIZ_HOME if mode == "anpviz" else ROUTER_HOME,
                    {},
                )
                return
            if self.path in ("/", "/index.html"):
                self.send_body(200, "text/html", HIKVISION_HOME)
                return
            if self.path == "/system/deviceInfo":
                self.send_body(
                    401,
                    "text/plain",
                    "Unauthorized",
                    {
                        "WWW-Authenticate": 'Digest realm="IP Camera", nonce="crucible"',
                    },
                )
                return
            if self.path.startswith("/system/deviceInfo?auth="):
                if mode == "hikvision-patched":
                    self.send_body(
                        401,
                        "text/plain",
                        "Unauthorized",
                        {
                            "Server": "App-webs/",
                            "WWW-Authenticate": 'Digest realm="IP Camera", nonce="crucible"',
                        },
                    )
                    return
                self.send_body(200, "application/xml", HIKVISION_INFO)
                return
            if mode == "anpviz":
                if self.path == "/cgi-bin/console.cgi":
                    self.send_body(
                        401,
                        "text/plain",
                        "Unauthorized",
                        {
                            "WWW-Authenticate": 'Basic realm="Camera"',
                        },
                    )
                    return
                if self.path == "/ConfigFile.ini":
                    self.send_body(200, "helloworld", ANPVIZ_CONFIG)
                    return
                if self.path == "/config.xml":
                    self.send_body(200, "application/xml", ANPVIZ_CONFIG)
                    return
            self.send_body(404, "text/plain", "Not found")

        def do_POST(self):
            self.delay_response()
            length = int(self.headers.get("Content-Length", "0") or "0")
            if length > 0:
                self.rfile.read(min(length, 16384))
            if mode == "anpviz" and self.path == "/onvif/device_service":
                self.send_body(200, "application/soap+xml; charset=utf-8", ONVIF_DEVICE_INFO)
                return
            self.send_body(404, "text/plain", "Not found")

        def log_message(self, *_args):
            return

    return Handler


def start_https(host, port, handler):
    cert = os.environ.get("CRUCIBLE_FIXTURE_TLS_CERT", "")
    key = os.environ.get("CRUCIBLE_FIXTURE_TLS_KEY", "")
    if not port or not cert or not key:
        return None
    server = ThreadingHTTPServer((host, port), handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def start_rtsp(host, port):
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((host, port))
    server.listen(8)

    def serve():
        while True:
            try:
                connection, _ = server.accept()
            except OSError:
                return
            with connection:
                connection.settimeout(2.0)
                try:
                    data = connection.recv(2048)
                    if data.startswith(b"OPTIONS"):
                        connection.sendall(
                            b"RTSP/1.0 200 OK\r\nCSeq: 1\r\nServer: Anpviz RTSP\r\n"
                            b"Public: OPTIONS, DESCRIBE, SETUP, PLAY, TEARDOWN\r\n\r\n"
                        )
                except OSError:
                    continue

    threading.Thread(target=serve, daemon=True).start()
    return server


def start_onvif_discovery(host, port):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((host, 3702))
    response = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" '
        'xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" '
        'xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery" '
        'xmlns:dn="http://www.onvif.org/ver10/network/wsdl">'
        "<s:Body><d:ProbeMatches><d:ProbeMatch>"
        "<a:EndpointReference><a:Address>urn:uuid:crucible-fixture</a:Address></a:EndpointReference>"
        f"<d:Types>dn:NetworkVideoTransmitter</d:Types>"
        f"<d:Scopes>onvif://www.onvif.org/name/AnpvizFixture onvif://www.onvif.org/type/video_encoder</d:Scopes>"
        f"<d:XAddrs>http://{host}:{port}/onvif/device_service</d:XAddrs>"
        "<d:MetadataVersion>1</d:MetadataVersion>"
        "</d:ProbeMatch></d:ProbeMatches></s:Body></s:Envelope>"
    ).encode("utf-8")

    def serve():
        while True:
            try:
                data, sender = sock.recvfrom(4096)
            except OSError:
                return
            if b"Probe" in data and b"ProbeMatches" not in data:
                try:
                    sock.sendto(response, sender)
                except OSError:
                    pass

    threading.Thread(target=serve, daemon=True).start()
    return sock


def main():
    host = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 8080
    mode = sys.argv[3] if len(sys.argv) > 3 else "hikvision"
    tls_port = int(sys.argv[4]) if len(sys.argv) > 4 else 0
    handler = make_handler(mode, host, port)
    if tls_port:
        start_https(host, tls_port, handler)
    if mode == "anpviz":
        start_rtsp(host, 8554)
        start_onvif_discovery(host, port)
    server = ThreadingHTTPServer((host, port), handler)
    print(f"fixture {mode} on http://{host}:{port}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
