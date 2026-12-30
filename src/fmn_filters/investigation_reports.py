"""Exportações locais. O relatório de atendimento usa somente campos permitidos."""
import csv
from io import StringIO
from textwrap import wrap

from . import attacks, ip_class
from .abuse_lookup import fmt_ts
from .soc_triage import confidence


def safe(value):
    text = "" if value is None else str(value)
    text = " ".join(text.replace("\x00", "").splitlines())
    return "'" + text if text.lstrip().startswith(("=", "+", "-", "@")) else text


def events_csv(events, tz, zone, nat_access):
    """Uma linha por evento, mesmo quando vários são agrupados no Admin."""
    out = StringIO(newline="")
    writer = csv.writer(out, delimiter=";")
    writer.writerow(["evento", "utc", zone, "sentido", "tipo", "escopo", "ip_local", "ip_publico",
                     "ip_privado", "pool", "ip_remoto", "remotos_registrados", "protocolo",
                     "porta_origem", "porta_destino", "servico_provavel", "pps", "mbps",
                     "regra", "severidade", "fontes_c2", "situacao_porta", "recorrencia_observada",
                     "evidencia", "alocacoes_min", "portas_ativas"])
    for e in events:
        d = e["details"]
        contact = d.get("evidencia_contato") or {}
        if not isinstance(contact, dict):
            contact = {}
        public, private = "", ""
        local = e["local_ip"]
        if ip_class.classify(local) == "public":
            public = local
        if nat_access:
            for candidate in (e["subscriber_ip"], local):
                if ip_class.classify(candidate) in ("shared", "private"):
                    private = candidate
                    break
        elif ip_class.classify(local) in ("private", "shared"):
            local = ""
        src, dst = e["local_port"], e["remote_port"]
        if e["direction"] == "in":
            src, dst = dst, src
        proto = e["protocol"]
        rates = e["detection"] in ("flow","filter")
        item = attacks.group_events([e])[0][0]
        writer.writerow(map(safe, [
            e.get("event_id"), fmt_ts(e["event_time"]), fmt_ts(e["event_time"],tz),
            e["direction"], e["detection"], e["scope"], local, public, private, e["pool"],
            d.get("remote_ip"), " ".join(map(str,d.get("top_remote_ips") or [])), proto,
            src or "", dst or "", attacks.service(proto,dst) or attacks.service(proto,src),
            e["pps"] if rates else "", e["mbps"] if rates else "", e["rule_name"], e["severity"],
            d.get("listas"), contact.get("situacao_porta"), contact.get("recorrencia_observada"),
            confidence(item), d.get("allocs_per_min"), d.get("active_ports")]))
    return "\ufeff"+out.getvalue()


def overview(result):
    """Usa a janela efetiva F2. Não soma entrada e saída nem mistura detectores."""
    sections = result["sections"]
    seconds = (result["traffic_end"] - result["start"]).total_seconds()
    cards = []
    for side in ("entrada", "saída"):
        part = sections.get("Tráfego observado — "+side)
        if not part or part["error"] or part["limited"] or seconds <= 0 or not part["rows"]:
            status = ("Sem registros" if part and not part["error"] and not part["limited"]
                      else "Cobertura limitada")
            cards.append((side,status))
            continue
        mbps = sum(float(row[3]) for row in part["rows"])*8/seconds/1e6
        pps = sum(float(row[4]) for row in part["rows"])/seconds
        cards.append((side,f"{mbps:.3f} Mbps · {pps:.1f} pps"))
    return cards


def report_lines(result, client):
    yield "Período UTC    %s a %s" % (result["start"],result["end"])
    yield "Tráfego observado até %s UTC" % result["traffic_end"]
    yield "Taxas médias estimadas por amostragem. Não comprovam autoria ou ataque."
    if result["incomplete"]:
        yield "ATENÇÃO   Consulta limitada ou fontes indisponíveis."
    if not client:
        yield "Endereço    " + result["ip"]
        yield "Triagem    " + result["priority"]
    for side, value in overview(result):
        yield "Tráfego de " + side + "    " + value
    if client:
        yield ""
        yield "Resumo de atendimento"
        yield "Os valores descrevem um endereço observado na borda da rede."
        yield "Um endereço pode ser compartilhado por vários usuários."
        yield "O vínculo com um assinante exige validação do mapeamento no período."
        yield "A ausência de amostras não exclui atividade."
        return
    yield "Dados internos. As fontes podem se sobrepor. Não somar contagens."
    yield from result["reasons"]
    for title, part in result["sections"].items():
        yield ""
        yield title
        if part["error"]:
            yield "Fonte indisponível"
            continue
        if part["limited"]:
            yield "Resultados limitados aos primeiros 100 registros."
        if not part["rows"]:
            yield "Sem correspondência"
            continue
        yield " | ".join(part["cols"])
        for row in part["rows"]:
            yield " | ".join(safe(v) or "-" for v in row)


def pdf(result, client=False):
    """PDF A4, fontes padrão WinAnsi. Dados sempre codificados como strings hexadecimais."""
    lines = []
    for line in report_lines(result, client):
        lines.extend(wrap(line, width=92) or [""])
        if len(lines) > 12000:
            raise ValueError("Relatório muito extenso. Reduza o período.")
    pages = [lines[i:i+46] for i in range(0,len(lines),46)]
    title = "Resumo de atendimento" if client else "Investigação por IP   /   SOC"
    objects = ["<< /Type /Catalog /Pages 2 0 R >>",
               "<< /Type /Pages /Count %d /Kids [%s] >>" % (len(pages),
                 " ".join(f"{5+i*2} 0 R" for i in range(len(pages)))),
               "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>",
               "<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>"]

    def text(x,y,value,font="F2",size=9):
        encoded = value.encode("cp1252","replace").hex()
        return f"BT /{font} {size} Tf {x} {y} Td <{encoded}> Tj ET\n"

    for i, page in enumerate(pages):
        stream = "0.07 0.16 0.25 rg 0 766 595 76 re f 0.15 0.74 0.73 rg 0 761 595 5 re f 1 g\n"
        stream += text(40,797,"OrbyFlow    /    "+title,"F1",16) + "0.07 0.16 0.25 rg\n"
        for n,line in enumerate(page):
            stream += text(40,735-n*15,line)
        stream += text(40,30,"ATENDIMENTO" if client else "USO INTERNO   /   SOC","F1")
        stream += text(475,30,f"{i+1} / {len(pages)}")
        objects.append("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] "
                       "/Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> "
                       f"/Contents {6+i*2} 0 R >>")
        objects.append(f"<< /Length {len(stream)} >>\nstream\n{stream}endstream")
    buf = bytearray(b"%PDF-1.4\n")
    offsets = []
    for i,obj in enumerate(objects,1):
        offsets.append(len(buf))
        buf.extend(f"{i} 0 obj\n{obj}\nendobj\n".encode("ascii"))
    start = len(buf)
    buf.extend(f"xref\n0 {len(objects)+1}\n0000000000 65535 f \n".encode())
    for offset in offsets:
        buf.extend(f"{offset:010d} 00000 n \n".encode())
    buf.extend(f"trailer\n<< /Size {len(objects)+1} /Root 1 0 R >>\nstartxref\n{start}\n%%EOF\n".encode())
    return bytes(buf)
