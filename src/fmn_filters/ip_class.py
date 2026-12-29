"""Classificação operacional do endereço observado, independente da tabela de assinantes."""
from ipaddress import ip_address, ip_network

CHOICES = {"all": "Todos", "public": "Públicos", "private": "Privados",
           "shared": "CGNAT compartilhado", "special": "Especiais", "invalid": "Ausentes ou inválidos"}
FAMILIES = {"all": "Todas", "4": "IPv4", "6": "IPv6"}

# Política explícita e reproduzível nas versões de Python e nos dois bancos.
# As exceções específicas precedem os blocos maiores. Não verifica anúncio BGP.
RANGES = [
    ("private", ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")),
    ("shared", ("100.64.0.0/10",)),
    ("public", ("192.0.0.9/32", "192.0.0.10/32", "2001:1::1/128", "2001:1::2/128",
                "2001:1::3/128", "2001:3::/32", "2001:4:112::/48", "2001:30::/28")),
    ("special", ("0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "192.0.0.0/24",
                 "192.0.2.0/24", "192.88.99.0/24", "198.18.0.0/15", "198.51.100.0/24",
                 "203.0.113.0/24", "224.0.0.0/3", "2001::/23", "2001:db8::/32",
                 "2002::/16", "3fff::/20")),
    ("public", ("0.0.0.0/0", "2000::/3")),
]
NETWORKS = [(key, tuple(map(ip_network, nets))) for key, nets in RANGES]


def classify(value):
    if not isinstance(value, str) or "%" in value:
        return "invalid"
    try:
        ip = ip_address(value)
    except ValueError:
        return "invalid"
    return next((key for key, nets in NETWORKS if any(ip in net for net in nets)), "special")


def expression(column, ch=False, family=False):
    if column not in ("src_ip", "dst_ip"):
        raise ValueError("Coluna IP inválida")
    packed = f"INET6_ATON({column})"
    def valid(version):
        if ch:
            return f"isIPv{version}String({column})"
        return f"LENGTH({packed})={4 if version == 4 else 16}"

    if family:
        return f"(CASE WHEN {valid(4)} THEN '4' WHEN {valid(6)} THEN '6' ELSE '' END)"

    def contains(net):
        if ch:
            # ClickHouse pode avaliar ramos do CASE mesmo para entradas inválidas.
            safe = f"if({valid(net.version)},{column},'::')"
            return f"isIPAddressInRange({safe},'{net}')"
        return (f"({valid(net.version)} AND {packed} BETWEEN UNHEX('{net.network_address.packed.hex()}') "
                f"AND UNHEX('{net.broadcast_address.packed.hex()}'))")

    sql = "(CASE "
    for key, nets in NETWORKS:
        sql += "WHEN " + " OR ".join(map(contains, nets)) + f" THEN '{key}' "
    return sql + f"WHEN {valid(6)} THEN 'special' ELSE 'invalid' END)"
