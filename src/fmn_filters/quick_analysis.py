"""Presets de investigação nfdump; não geram alarmes nem fazem mitigação.

Os filtros da análise avançada salvos no MariaDB podem conter {ip}.
Se não contiverem, o IP solicitado é aplicado com E (AND) ao filtro original.
Nenhuma substituição textual livre é permitida além desse parâmetro exato.
"""
from __future__ import annotations
from ipaddress import ip_address
from .flow_query import MAX_EXPR

# key, titulo, expressao com {ip}, modo de agregacao preferido, descricao
PRESETS = (
    ("trafego-origem", "Todo tráfego originado pelo IP", "src ip {ip}", "dstip",
     "Destinos e volume observados. Em IP público CGNAT há vários assinantes."),
    ("trafego-destino", "Todo tráfego recebido pelo IP", "dst ip {ip}", "srcip",
     "Origens externas e volume recebidos."),
    ("ssh-telnet", "Possível scan SSH / Telnet / IoT (saída)",
     "src ip {ip} and proto tcp and dst port in [22 23 2323 7547 5555]", "dstip",
     "Padrão de conexão a serviços de administração. Contato isolado não é ataque."),
    ("ssh-telnet-syn", "SYN SSH / Telnet (saída)",
     "src ip {ip} and proto tcp and dst port in [22 23 2323] and flags S and not flags A",
     "dstip", "Fluxos amostrados com SYN para portas remotas. Não confirma estabelecimento."),
    ("tcp-9200", "Acessos à porta TCP/9200 (saída)",
     "src ip {ip} and proto tcp and dst port 9200", "dstip",
     "Investigar a varredura observada. Requer nfcapd bruto; o rollup pode zerar TCP/9200."),
    ("servicos-risco", "Portas de administração (saída)",
     "src ip {ip} and proto tcp and dst port in [21 22 23 2323 445 1433 3306 3389 5900 6379 8291 9200]",
     "dstport", "Volume por porta, sem concluir infecção."),
    ("smtp", "SMTP externo (saída)",
     "src ip {ip} and proto tcp and dst port in [25 465 587]", "dstip",
     "Tráfego SMTP observado; pode ser legítimo."),
    ("syn-flood", "SYN recebido",
     "dst ip {ip} and proto tcp and flags S and not flags AFRPU", "srcip",
     "Padrão SYN; interpretar com pps, duração e linha de base."),
    ("reflexao-udp", "Reflexão / amplificação UDP recebida",
     "dst ip {ip} and proto udp and src port in [53 123 1900 389 161 19 11211]", "srcip",
     "Respostas em portas comuns de reflexão. Não é prova isolada de ataque."),
    ("udp-saida", "UDP originado pelo IP",
     "src ip {ip} and proto udp", "dstport",
     "Ranking de destinos UDP, incluindo aplicações legítimas como QUIC."),
    ("icmp-recebido", "ICMP recebido",
     "dst ip {ip} and (proto icmp or proto 58)", "srcip",
     "ICMP IPv4/IPv6 observado, informativo sem um limiar de volume."),
    ("todos-ip", "Todo tráfego envolvendo o IP",
     "ip {ip}", "proto", "Todos os protocolos em que o IP é origem ou destino."),
)
PRESET_BY_ID = {p[0]: p for p in PRESETS}
SIDES = {"any": "ip", "src": "src ip", "dst": "dst ip"}


def choices(saved):
    """Lista unificada: modelos de investigação + filtros do MariaDB."""
    entries = [dict(id="p:" + key, name=label, expr=expr, mode=mode,
                    description=desc, category="Investigação rápida", builtin=True)
               for key, label, expr, mode, desc in PRESETS]
    entries += [dict(id="s:" + str(item["id"]), name=item["name"],
                     expr=item["expr"], mode="dstip",
                     description=item.get("description", ""),
                     category=item.get("category", "Filtros salvos"), builtin=item.get("builtin"))
                for item in saved]
    return entries


def selected(ident, saved):
    if not isinstance(ident, str) or len(ident) > 64:
        raise ValueError("filtro selecionado inválido")
    found = next((entry for entry in choices(saved) if entry["id"] == ident), None)
    if found is None:
        raise ValueError("filtro não encontrado ou removido; atualize a página")
    return found


def compile_for_ip(expr: str, raw_ip: str, side: str = "any") -> str:
    """Retorna nfdump seguro para IP; a expressão ainda passa pelo parser nfdump."""
    try:
        ip = str(ip_address(raw_ip.strip()))
    except (ValueError, AttributeError):
        raise ValueError("informe um IP IPv4 ou IPv6 válido")
    if side not in SIDES:
        raise ValueError("lado do IP inválido")
    expr = (expr or "").strip()
    if not expr or len(expr) > MAX_EXPR:
        raise ValueError("filtro salvo vazio ou longo demais")
    if "{ip}" in expr:
        expanded = expr.replace("{ip}", ip)
    else:
        if "{" in expr or "}" in expr:
            raise ValueError("modelo contém parâmetro não reconhecido; use {ip}")
        expanded = "(" + expr + ") and " + SIDES[side] + " " + ip
    if len(expanded) > MAX_EXPR:
        raise ValueError("consulta excedeu o tamanho máximo do nfdump")
    return expanded
