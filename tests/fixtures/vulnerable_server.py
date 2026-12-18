import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 8000

FILES = {
    "/.env": "APP_ENV=production\nDB_PASSWORD=supersecret\nSECRET_KEY=abc123\n",
    "/.git/HEAD": "ref: refs/heads/main\n",
    "/phpinfo.php": "<html><title>phpinfo()</title>PHP Version 8.2.1</html>",
    "/swagger.json": '{"swagger": "2.0", "info": {}}',
}

INDEX = b"<html><head><title>Lab</title></head><body>Warden lab</body></html>"


class Handler(BaseHTTPRequestHandler):
    server_version = "Apache/2.4.49"

    def _reply(self, status, body=b"", headers=()):
        self.send_response(status)
        for key, value in headers:
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _cors(self):
        origin = self.headers.get("Origin")
        if not origin:
            return []
        return [
            ("Access-Control-Allow-Origin", origin),
            ("Access-Control-Allow-Credentials", "true"),
        ]

    def do_GET(self):
        path = self.path.split("?")[0]
        if path in FILES:
            body = FILES[path].encode()
            self._reply(200, body, [("Content-Type", "text/plain")])
        elif path == "/phpmyadmin/":
            self._reply(200, b"<html>phpMyAdmin login</html>", [("Content-Type", "text/html")])
        elif path == "/":
            headers = [
                ("Content-Type", "text/html"),
                ("Set-Cookie", "sessionid=abc123; Path=/"),
                ("Set-Cookie", "pref=dark; Path=/; SameSite=None"),
            ] + self._cors()
            self._reply(200, INDEX, headers)
        else:
            self._reply(404, b"not found", [("Content-Type", "text/plain")])

    def do_OPTIONS(self):
        self._reply(204, b"", [("Allow", "GET, HEAD, POST, PUT, DELETE, OPTIONS, TRACE")])

    def do_TRACE(self):
        lines = [f"{key}: {value}" for key, value in self.headers.items()]
        body = ("\r\n".join(lines)).encode()
        self._reply(200, body, [("Content-Type", "message/http")])

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
