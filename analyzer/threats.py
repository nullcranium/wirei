import re

class ThreatDetector:
    def __init__(self):
        self.keywords = ["password", "login", "user", "admin", "secret"]

    def check_payload(self, payload):
        if not payload:
            return None
        try:
            text = payload.decode('utf-8', errors='ignore')
            for keyword in self.keywords:
                if re.search(rf"\b{keyword}\b", text, re.IGNORECASE):
                    return f"Found '{keyword}'"
        except:
            pass
        return None
