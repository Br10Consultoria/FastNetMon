"""Categorias opcionais, explícitas, para filtros guiados nfdump.

São filtros por protocolo/porta e não identificadores de aplicação: QUIC,
HTTPS e outras aplicações podem compartilhar portas ou usar portas variáveis.
"""
SERVICES = {
    "web": ("Web TCP 80/443/8080/8443", (("tcp", (80, 443, 8080, 8443)),)),
    "quic": ("QUIC / UDP 443 (porta, não aplicativo)", (("udp", (443,)),)),
    "dns": ("DNS 53 TCP/UDP e DNS-over-TLS 853", (("udp", (53,)), ("tcp", (53, 853)))),
    "mail": ("E-mail SMTP 25/465/587", (("tcp", (25, 465, 587)),)),
    "ssh": ("SSH/Telnet 22/23/2323", (("tcp", (22, 23, 2323)),)),
    "windows": ("SMB/RDP 445/3389", (("tcp", (445, 3389)),)),
    "voip": ("SIP/VoIP 5060/5061", (("udp", (5060, 5061)), ("tcp", (5060, 5061)))),
    "vpn": ("VPN IPsec 500/4500 UDP", (("udp", (500, 4500)),)),
    "stun": ("STUN/TURN UDP 3478", (("udp", (3478,)),)),
    "ntp": ("NTP UDP 123", (("udp", (123,)),)),
    "sql": ("SQL e bancos TCP 1433/3306/5432/6379/27017",
            (("tcp", (1433, 3306, 5432, 6379, 27017)),)),
}
SIDES = {"src", "dst", "any"}


def service_clause(key, side="dst"):
    if not key:
        return ""
    if key not in SERVICES:
        raise ValueError("serviço predefinido desconhecido")
    if side not in SIDES:
        raise ValueError("lado do serviço inválido")
    groups = []
    for proto, ports in SERVICES[key][1]:
        label = (side + " " if side != "any" else "") + "port"
        port_expr = (f"{label} {ports[0]}" if len(ports) == 1 else
                     label + " in [" + " ".join(map(str, ports)) + "]")
        groups.append(f"(proto {proto} and {port_expr})")
    return "(" + " or ".join(groups) + ")"
