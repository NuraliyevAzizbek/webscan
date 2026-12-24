from http.server import BaseHTTPRequestHandler, HTTPServer


class CookieTestHandler(BaseHTTPRequestHandler):

    def do_GET(self):

        self.send_response(200)

        self.send_header(
            "Content-Type",
            "text/html; charset=utf-8"
        )

        self.send_header(
            "Set-Cookie",
            "sessionid=test_session; Path=/"
        )

        self.send_header(
            "Set-Cookie",
            "theme=dark; SameSite=Lax; Path=/"
        )

        self.send_header(
            "Set-Cookie",
            "auth_token=test_token; "
            "HttpOnly; SameSite=None; Path=/"
        )

        self.end_headers()

        self.wfile.write(
            b"<html><body>Cookie Test</body></html>"
        )


if __name__ == "__main__":

    server = HTTPServer(
        ("127.0.0.1", 8765),
        CookieTestHandler
    )

    print("Cookie test server: http://127.0.0.1:8765")

    server.serve_forever()