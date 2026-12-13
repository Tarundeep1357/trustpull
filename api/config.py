import server
from vercel_api import VercelHandler


class handler(VercelHandler):
    def do_GET(self):
        self.send_json(200, server.public_auth_config())
