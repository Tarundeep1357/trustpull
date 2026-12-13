from vercel_api import VercelHandler


class handler(VercelHandler):
    def do_POST(self):
        self.project_advice_request()
