import server

from vercel_api import VercelHandler


class handler(VercelHandler):
    def do_GET(self):
        readiness = server.deployment_readiness()
        self.send_json(200 if readiness["ready"] else 503, {
            "ok": readiness["ready"],
            "service": "TrustPull MVP",
            "scan_mode": "public GitHub static analysis and OSV dependency advisories",
            "readiness": readiness,
        })
