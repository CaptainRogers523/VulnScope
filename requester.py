import requests

class Requester:
    def __init__(self):
        self.headers = {
            "User-Agent": "VulnScope/1.0"
        }

    def send_request(self, url):
        try:
            response = requests.get(
                url,
                headers=self.headers,
                timeout=15,
                allow_redirects=True
            )
            return response
        except requests.exceptions.RequestException as e:
            print("[!] Request error:", e)
            return None
