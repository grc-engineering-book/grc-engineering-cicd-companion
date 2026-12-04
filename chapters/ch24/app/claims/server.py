"""Minimal HTTP service for the Chapter 24 container examples."""
import http.server
import json


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/healthz":
            body = json.dumps({"status": "ok"}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_error(404)

    def log_message(self, fmt, *args):
        pass


def main():
    http.server.ThreadingHTTPServer(("0.0.0.0", 8080),
                                    Handler).serve_forever()


if __name__ == "__main__":
    main()
