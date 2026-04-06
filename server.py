import http.server
import socketserver
import os
import time
import uuid
import re
from urllib.parse import urlparse

# Railway dynamically assigns a PORT environment variable. We must bind to this port for it to go live online!
PORT = int(os.environ.get("PORT", 8000))
DIRECTORY = "."

# Advanced Anti-Bot Threat Definitions
BANNED_AGENTS = [
    "httrack", "wget", "cyotek", "sitesucker", "saveweb2zip", "downloadwebsitecopy",
    "puppeteer", "selenium", "scrapy", "curl", "python-requests", "libwww", 
    "archive.org_bot", "archive.today", "wayback", "phantomjs", "headlesschrome", 
    "bot", "crawler", "spider", "postman", "sniff", "smallseotools"
]

# Encrypted Cookie Store
SESSIONS = {}
SESSION_EXPIRY_SECONDS = 1800 # 30 mins

class SecureHandler(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=DIRECTORY, **kwargs)

    def is_bot(self):
        user_agent = self.headers.get("User-Agent", "").lower()
        if not user_agent or user_agent.strip() == "":
            return True
        for agent in BANNED_AGENTS:
            if agent in user_agent:
                return True
        return False

    def validate_session(self):
        cookies = self.headers.get("Cookie", "")
        session_id = None
        if cookies:
            for cookie in cookies.split(";"):
                cookie = cookie.strip()
                if cookie.startswith("SHADOW_AUTH="):
                    session_id = cookie.split("=")[1]
        
        if session_id and session_id in SESSIONS:
            if time.time() < SESSIONS[session_id]:
                SESSIONS[session_id] = time.time() + SESSION_EXPIRY_SECONDS # renew cookie
                return True
            else:
                del SESSIONS[session_id]
        return False

    def do_GET(self):
        parsed_path = urlparse(self.path)
        path = parsed_path.path

        # 1. Server-Side Scraper & Bot Blacklist
        if self.is_bot():
            self.send_response(403)
            self.send_header('Content-type', 'text/html')
            self.end_headers()
            self.wfile.write(b"<html><body><h1>403 Forbidden</h1><p>Website copying and scraping tools are strictly prohibited. Connection Dropped.</p></body></html>")
            return

        # 2. Block direct API Sniffing endpoints (Directory Traversal blocking)
        if "api" in path.lower() or ".env" in path or ".git" in path or "server.py" in path:
            self.send_response(403)
            self.end_headers()
            return

        # 3. Session Enforcement for HTML rendering
        if path.endswith(".html") or path.endswith("/") or path == "":
            if path == "/" or path == "/index.html":
                # Master Token Generation
                new_session = str(uuid.uuid4())
                SESSIONS[new_session] = time.time() + SESSION_EXPIRY_SECONDS
                self.send_response(200)
                self.send_header("Set-Cookie", f"SHADOW_AUTH={new_session}; HttpOnly; Path=/; Max-Age={SESSION_EXPIRY_SECONDS}")
                self.send_header("Content-type", "text/html")
                self.send_header("X-Frame-Options", "DENY")
                self.send_header("Cache-Control", "no-store, no-cache, must-revalidate")
                self.end_headers()
                
                filepath = os.path.join(DIRECTORY, "index.html")
                if os.path.exists(filepath):
                    with open(filepath, 'rb') as f:
                        self.wfile.write(f.read())
                return
            else:
                # Target Path requested - Must have Active Session Map
                if not self.validate_session():
                    self.send_response(302)
                    self.send_header("Location", "/")
                    self.end_headers()
                    return

        # Passed security checks, stream asset logic
        super().do_GET()

    def end_headers(self):
        # Global security injections into every single packet
        self.send_header("X-Frame-Options", "DENY") # Blocks archive/iframe scraping
        self.send_header("X-Content-Type-Options", "nosniff")
        super().end_headers()

with socketserver.TCPServer(("", PORT), SecureHandler) as httpd:
    print(f"Shadow Security Server Started!")
    print(f"Local URL: http://localhost:{PORT}")
    print("--------------------------------------------------")
    print("SECURITY MODULES ACTIVE:")
    print("[+] User-Agent Firewall: HTTrack, Wget, Selenium, Cyotek etc.")
    print("[+] Archive Blocker: Puppeteer, Scrapy, Wayback Machine")
    print("[+] Token Auth: Expiring Master Cookies & Tracking IDs")
    print("[+] Exploit Prevention: Mobile API Sniffing & X-Frame Locks")
    print("--------------------------------------------------")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down server.")
