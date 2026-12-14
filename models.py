class HighRiskLinkError(Exception):
    pass


class URLCheck:
    def __init__(self, url, flag, length, status):
        self._url = url
        self.flag = flag
        self.length = length
        self.status = status

    def get_url(self):
        return self._url

    def risk_score(self):
        return 0

    def to_row(self):
        return [self._url, self.flag, self.length, self.risk_score(), self.status]


class SafeURL(URLCheck):
    def __init__(self, url, length):
        super().__init__(url, "none", length, "SAFE")

    def risk_score(self):
        return 10


class PhishingURL(URLCheck):
    def __init__(self, url, flag, length):
        super().__init__(url, flag, length, "PHISHING")

    def risk_score(self):
        return 90 if self.length > 45 else 70