"""Consulta INDIVIDUAL autenticada de IP na Spamhaus ZEN pela API HTTPS.

Esta funcao nao faz varredura de CIDRs: acesso, limites e termos de uso da
assinatura comercial sao definidos pela Spamhaus. Nunca exibir ou logar token.
"""
from __future__ import annotations

from ipaddress import ip_address
import json
import re
import urllib.error
import urllib.request

BASE = "https://apibl.spamhaus.net/lookup/v1/ZEN/"
CODES = {
    1002: "SBL", 1003: "CSS (SBL)", 1004: "XBL / CBL",
    1009: "DROP", 1010: "PBL (politica)", 1011: "PBL (politica)"
}
PBL = {1010, 1011}


def valid_key(value):
    return bool(re.fullmatch(r"[A-Za-z0-9_+./=\-]{20,1024}", value or ""))


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        # Nunca repassar token Bearer para outro dominio via redirecionamento.
        return None


def check_ip(ip, key, opener=None):
    if not valid_key(key):
        raise ValueError("Informe uma chave de consulta HTTPS Spamhaus valida no painel")
    try:
        target = str(ip_address(ip))
    except ValueError:
        raise ValueError("Informe um unico endereco IPv4 ou IPv6 valido") from None
    request = urllib.request.Request(BASE + target, headers={
        "Authorization": "Bearer " + key,
        "Accept": "application/json",
        "User-Agent": "OrbyFlow-reputation/1.0"
    })
    if opener is None:
        opener = urllib.request.build_opener(NoRedirect()).open
    try:
        with opener(request, timeout=12) as response:
            payload = response.read(16384)
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return {"ip": target, "listed": False, "codes": [], "pbl_only": False}
        if exc.code in (401, 403):
            raise ValueError("Spamhaus HTTPS: credencial sem autorizacao (HTTP %d)" % exc.code) from None
        if exc.code == 429:
            raise ValueError("Spamhaus HTTPS: limite de consultas atingido (HTTP 429)") from None
        raise ValueError("Spamhaus HTTPS indisponivel (HTTP %d)" % exc.code) from None
    except urllib.error.URLError:
        raise ValueError("Nao foi possivel conectar a API HTTPS da Spamhaus") from None
    try:
        data = json.loads(payload)
        codes = data.get("resp") or []
        if not isinstance(codes, list) or any(type(code) is not int for code in codes):
            raise ValueError("Formato inesperado na resposta Spamhaus")
    except (ValueError, TypeError, AttributeError):
        raise ValueError("Resposta da API Spamhaus em formato inesperado") from None
    return {"ip": target, "listed": any(code not in PBL for code in codes),
            "codes": [CODES.get(c, "codigo %s" % c) for c in codes],
            "pbl_only": bool(codes) and all(c in PBL for c in codes)}
