"""ES 客户端 — requests 直连"""
import logging
import requests
from requests.auth import HTTPBasicAuth

logger = logging.getLogger(__name__)


def get_es_client(cfg: dict):
    host = cfg["ES_HOST"].rstrip("/")
    auth = HTTPBasicAuth(cfg.get("ES_USER", ""), cfg.get("ES_PASSWORD", ""))

    class Client:
        def search(self, index, body, ignore_unavailable=False):
            url = f"{host}/{index}/_search"
            params = {"ignore_unavailable": "true"} if ignore_unavailable else {}
            r = requests.post(url, json=body, auth=auth, timeout=120, verify=False, params=params)
            if r.status_code == 404 and ignore_unavailable:
                return {"hits": {"hits": []}}
            r.raise_for_status()
            return r.json()
    return Client()
