"""Cadastro de redes de transito, separado do CGNAT e da mitigacao.

Relatorio somente leitura da F2: estimativa por borda Huawei, uma face por
sentido. Nao infere estado BGP a partir de ausencia de fluxos.
"""
from ipaddress import ip_network, collapse_addresses
from datetime import timedelta

MAX_CUSTOMERS = 64
MAX_PREFIXES = 256


def validate_customers(customers, own=()):
    if not isinstance(customers, list) or len(customers) > MAX_CUSTOMERS:
        raise ValueError("clientes BGP: lista de ate 64 clientes")
    seen = [(ip_network(c), "rede propria") for c in own]
    names = set()
    count = 0
    for c in customers:
        if not isinstance(c, dict) or set(c) != {"name", "asn", "cidrs"}:
            raise ValueError("cliente BGP: nome, ASN e prefixos obrigatorios")
        name = c["name"]
        if (not isinstance(name, str) or not 1 <= len(name) <= 64
                or any(ord(x) < 32 or x == "|" for x in name)
                or name != name.strip() or name.casefold() in names):
            raise ValueError("nome de cliente invalido ou duplicado")
        names.add(name.casefold())
        if type(c["asn"]) is not int or not 1 <= c["asn"] <= 4294967295:
            raise ValueError("ASN invalido")
        if not isinstance(c["cidrs"], list) or not c["cidrs"]:
            raise ValueError("informe os prefixos do cliente")
        for cidr in c["cidrs"]:
            if not isinstance(cidr, str):
                raise ValueError("prefixo deve ser texto")
            n = ip_network(cidr, strict=True)
            if not n.is_global or n.is_multicast or n.is_reserved:
                raise ValueError("prefixo deve ser publico unicast: " + cidr)
            if any(n.version == old.version and n.overlaps(old) for old, _ in seen):
                raise ValueError("prefixo sobreposto a outra rede cadastrada: " + cidr)
            seen.append((n, name))
            count += 1
            if count > MAX_PREFIXES:
                raise ValueError("limite de 256 prefixos de transito")
    return customers


def own_prefixes(cfg, profile):
    return profile["protected_cidrs"] + cfg.get("ipv6_protected_cidrs", [])


def parse_customers(text):
    result = []
    for line in text.splitlines():
        if not line.strip():
            continue
        fields = line.split("|")
        if len(fields) != 3:
            raise ValueError("use Nome | ASN | prefixos separados por espaco")
        name, asn, prefixes = (x.strip() for x in fields)
        result.append({"name": name, "asn": int(asn.upper().removeprefix("AS")),
                       "cidrs": [str(ip_network(p, strict=True)) for p in prefixes.replace(",", " ").split()]})
    return validate_customers(result)


def report_query(groups, cfg, end, minutes=5):
    """Consulta parametrizada; a rede e determinada por IP, nunca pelo ASN exportado."""
    if cfg["source"] != "huawei" or not all(cfg["observation_ifindexes"].get(d) for d in ("in", "out")):
        raise ValueError("configure as bordas Huawei antes de consultar")
    if any(i <= 0 for d in ("in", "out") for i in cfg["observation_ifindexes"][d]):
        raise ValueError("ifIndex de borda deve ser positivo")
    parts, params = [], []
    for direction, ip, iface, number in (("in", "dst_ip", "input_if", 0), ("out", "src_ip", "output_if", 1)):
        cases, values = [], []
        for idx, group in enumerate(groups):
            conditions = []
            for cidr in group["cidrs"]:
                n = ip_network(cidr)
                conditions.append("(LENGTH(INET6_ATON(" + ip + "))=%s AND INET6_ATON(" + ip + ") BETWEEN UNHEX(%s) AND UNHEX(%s))")
                values.extend((len(n.network_address.packed), n.network_address.packed.hex(), n.broadcast_address.packed.hex()))
            if conditions:
                cases.append("WHEN " + " OR ".join(conditions) + " THEN " + str(idx))
        if not cases:
            continue
        indexes = cfg["observation_ifindexes"][direction]
        parts.append("SELECT CASE " + " ".join(cases) + " ELSE -1 END AS gid, '" + direction
                     + "' AS sentido, SUM(total_bytes) AS bytes, SUM(total_packets) AS packets,"
                     + " COUNT(DISTINCT bucket_utc) AS minutos FROM orby_ip_pairs_minute"
                     + " WHERE source='huawei' AND bucket_utc >= %s AND bucket_utc < %s"
                     + " AND netflow_direction=%s AND " + iface + " IN ("
                     + ",".join(["%s"] * len(indexes)) + ") GROUP BY gid HAVING gid>=0")
        params.extend(values + [end - timedelta(minutes=minutes), end, number] + indexes)
    if not parts:
        raise ValueError("nenhum prefixo cadastrado")
    return "SET STATEMENT max_statement_time=10 FOR " + " UNION ALL ".join(parts), tuple(params)


def validate_own_asns(mapping, own=None):
    """Associacao de monitoramento, sem autorizar mitigacao."""
    if not isinstance(mapping, list) or len(mapping) > MAX_CUSTOMERS:
        raise ValueError("associacao ASN: lista de ate 64 ASNs")
    synthetic, seen = [], set()
    for item in mapping:
        if not isinstance(item, dict) or set(item) != {"asn", "cidrs"}:
            raise ValueError("associacao ASN: informe ASN e prefixos")
        asn = item["asn"]
        if type(asn) is not int or not 1 <= asn <= 4294967295 or asn in seen:
            raise ValueError("ASN proprio invalido ou duplicado")
        seen.add(asn)
        synthetic.append({"name": "AS%d" % asn, **item})
    validate_customers(synthetic)
    if own is not None:
        allowed = {ip_network(c) for c in own}
        mapped = {ip_network(c) for item in mapping for c in item["cidrs"]}
        if not mapped <= allowed:
            raise ValueError("use os prefixos exatos cadastrados na rede propria")
        if any(a.version == b.version and a.overlaps(b) for a in mapped for b in allowed - mapped):
            raise ValueError("prefixos proprios sobrepostos: ajuste a associacao ASN")
    return mapping


def parse_own_asns(text):
    rows = []
    for line in text.splitlines():
        if not line.strip():
            continue
        fields = line.split("|")
        if len(fields) != 2:
            raise ValueError("use ASN | prefixos separados por espaco")
        asn, prefixes = (x.strip() for x in fields)
        rows.append({"asn": int(asn.upper().removeprefix("AS")),
                     "cidrs": [str(ip_network(p, strict=True)) for p in prefixes.replace(",", " ").split()]})
    return validate_own_asns(rows)


def consolidated_asns(cfg, profile):
    """Uniao exata dos prefixos proprios e clientes por ASN cadastrado."""
    own = own_prefixes(cfg, profile)
    customers = validate_customers(cfg.get("transit_customers", []), own)
    mapping = validate_own_asns(cfg.get("own_asn_prefixes", []), own)
    by_asn, mapped = {}, set()
    for item in mapping:
        nets = {ip_network(c) for c in item["cidrs"]}
        mapped.update(nets)
        by_asn.setdefault(item["asn"], set()).update(nets)
    for item in customers:
        by_asn.setdefault(item["asn"], set()).update(ip_network(c) for c in item["cidrs"])

    def collapse(nets):
        return [str(n) for v in (4, 6)
                for n in collapse_addresses(n for n in nets if n.version == v)]

    groups = [("AS%d" % asn, collapse(nets)) for asn, nets in sorted(by_asn.items())]
    missing = {ip_network(c) for c in own} - mapped
    if missing:
        groups.append(("Rede própria — ASN não associado", collapse(missing)))
    return groups
