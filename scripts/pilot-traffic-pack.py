"""Piloto temporário de escrita compacta. A reversão preserva os lotes."""
import argparse
import fcntl
import hashlib
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from shutil import disk_usage

HERE = Path(__file__).resolve().parent
CODE = HERE / "traffic_pack.py"
codec = runpy.run_path(str(CODE))
LIVE = Path("/opt/orbymon/src/fmn_filters/ingest_nfcapd.py")
UNIT = "orbymon-traffic-huawei.service"
SOC = "orbyflow-soc-observer.service"
MODULE = Path("/run/orbyflow-traffic-pack-v1.py")
DROP = Path("/run/systemd/system") / (UNIT + ".d") / "95-orbyflow-traffic-pack.conf"
BIND = f"{MODULE}:{LIVE}"
CONFIG = (f"[Service]\nBindReadOnlyPaths={BIND}\nEnvironment=PYTHONDONTWRITEBYTECODE=1\n"
          "Environment=PYTHONPYCACHEPREFIX=/run/orbyflow-traffic-pack-cache\n").encode()
TABLE = "orby_traffic_pack_v1"
DDL = """CREATE TABLE orby_traffic_pack_v1 (
 id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
 file_name VARCHAR(255) NOT NULL UNIQUE,
 file_size BIGINT UNSIGNED NOT NULL, mtime_ns BIGINT UNSIGNED NOT NULL,
 flows BIGINT UNSIGNED NOT NULL, nrows INT UNSIGNED NOT NULL, raw_bytes INT UNSIGNED NOT NULL,
 digest BINARY(32) NOT NULL, payload MEDIUMBLOB NOT NULL, packed_bytes INT UNSIGNED NOT NULL,
 created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
 restored TINYINT NOT NULL DEFAULT 0, INDEX pending(restored,id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='orbyflow-traffic-pack-v1'"""
ACCOUNT = "'orbymon_writer'@'127.0.0.1'"
BASE = "3b66e4c4d7e0b77b7d3872b2a4436a4d9caabb9f1d78efc48b36302814ede910"
SINK = "6e488fd746116d3d13e770edb50f8a8d5f0177d3d88c157b2188e41d7c11df58"


def require(ok, msg):
    if not ok:
        raise RuntimeError(msg)


def ctl(*args):
    return subprocess.check_output(["systemctl", "--no-pager", *args], text=True, timeout=30).strip()


def prop(unit, field):
    return ctl("show", unit, "-p", field, "--value")


def observer():
    ident = prop(SOC, "InvocationID")
    require(ident and prop(SOC, "ActiveState") == "active", "SOC inativo")
    return ident


def build(base, until):
    require(hashlib.sha256(base).hexdigest() == BASE, "Importador divergente do fb35af2")
    code = base.decode().replace("def save_file(db, source, path, stat, records, count):",
        CODE.read_text()+"\n\ndef _save_file(db, source, path, stat, records, count, compact=True):")
    old = "        process_file(records, cur)\n    db.commit()"
    require(code.count(old) == 1, "Ponto de gravação divergente")
    code = code.replace(old, f"""        if compact and source == 'huawei' and count and time.time() < {int(until)}:
            compact_traffic(cur, records, path, stat, count)
        else:
            process_file(records, cur)
    db.commit()""")
    # Qualquer falha antes do commit cancela também o checkpoint. Na repetição,
    # a chave única original continua protegendo contra confirmação ambígua.
    code = code.replace("def pending_files(", """def save_file(db, source, path, stat, records, count):
    try:
        return _save_file(db, source, path, stat, records, count)
    except Exception as exc:
        db.rollback()
        print("TRAFFIC_PACK retorno ao original", type(exc).__name__, flush=True)
        return _save_file(db, source, path, stat, records, count, False)


def pending_files(""")
    compile(code, str(LIVE), "exec")
    return code.encode()


def publish(path, content):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent) as fp:
        fp.write(content)
        fp.flush()
        os.fchmod(fp.fileno(), 0o644)
        os.link(fp.name, path)


def check_margin():
    policy = runpy.run_path(str(HERE / "pilot-storage-review.py"))
    require(policy["margin"](disk_usage("/var/lib/mysql")) > 2*1024**3, "Margem insuficiente")


def scalar(c, sql, args=()):
    c.execute(sql, args)
    return c.fetchone()[0]


def valid_table(c):
    c.execute("SELECT ENGINE,TABLE_COMMENT FROM information_schema.TABLES "
              "WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=%s", (TABLE,))
    row = c.fetchone()
    if not row:
        return False
    require(row == ("InnoDB","orbyflow-traffic-pack-v1"), "Tabela desconhecida")
    require(not scalar(c, "SELECT COUNT(*) FROM information_schema.TRIGGERS WHERE "
                       "TRIGGER_SCHEMA=DATABASE() AND EVENT_OBJECT_TABLE=%s", (TABLE,)), "Trigger inesperado")
    return True


def preflight(c):
    check_margin()
    require(hashlib.sha256(LIVE.with_name("mysql_sink.py").read_bytes()).hexdigest() == SINK,
            "mysql_sink.py divergente")
    build(LIVE.read_bytes(), 0)
    require(prop(UNIT, "User") == "orbymon" and "fmn_filters.ingest_nfcapd --source huawei" in prop(UNIT,"ExecStart")
            and prop("orbymon-traffic-huawei.timer", "ActiveState") == "active", "Unidade Huawei divergente")
    require(str(LIVE) not in prop(UNIT, "BindReadOnlyPaths") and not os.path.lexists(DROP)
            and not os.path.lexists(MODULE), "Sobreposição existente, consulte verify")
    require(scalar(c, "SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() "
                   "AND TABLE_NAME IN ('orby_ingested_files','orby_traffic_minute') AND ENGINE='InnoDB'") == 2,
            "Transação InnoDB indisponível")
    require(scalar(c, "SELECT COUNT(*) FROM mysql.user WHERE User='orbymon_writer' AND Host='127.0.0.1'") == 1,
            "Conta divergente")
    require(scalar(c, "SELECT @@max_allowed_packet") >= 8*1024**2, "Pacote SQL pequeno")
    for name in ("orby_ip_pairs_minute","orby_flow_minute"):
        require(scalar(c, f"SELECT EXISTS(SELECT 1 FROM {name} WHERE source='huawei' AND "
                       "bucket_utc >= UTC_TIMESTAMP()-INTERVAL 10 MINUTE AND bucket_utc <= UTC_TIMESTAMP())"),
                "Sem dados recentes "+name)
    require(not scalar(c, "SELECT COUNT(*) FROM information_schema.VIEWS WHERE TABLE_SCHEMA=DATABASE() "
                       "AND LOCATE('orby_traffic_minute',LOWER(VIEW_DEFINITION))>0"), "View dependente")
    require(not scalar(c, "SELECT COUNT(*) FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA=DATABASE() "
                       "AND EVENT_OBJECT_TABLE IN ('orby_traffic_minute','orby_ingested_files')"), "Trigger dependente")
    require(Path("/var/lib/grafana/dashboards/orbymon").is_dir(), "Catálogo ausente")
    require(not any("orby_traffic_minute" in p.read_text().lower()
                    for p in Path("/var/lib/grafana/dashboards/orbymon").glob("*.json")), "Painel dependente")
    valid_table(c)
    print("Prévia OK. A tabela antiga deixará de receber os lotes compactados durante o piloto.")


def simulate(c):
    c.execute("SELECT bucket_utc,src_asn,src_asn_name,src_country,dst_asn,dst_country,protocol,dst_port,"
              "total_packets,total_bytes,flow_records FROM orby_traffic_minute FORCE INDEX (PRIMARY) "
              "WHERE bucket_utc=DATE_FORMAT(UTC_TIMESTAMP()-INTERVAL 20 MINUTE,'%%Y-%%m-%%d %%H:%%i:00') LIMIT 20001", ())
    rows = list(c.fetchall())
    require(0 < len(rows) <= 20000, "Amostra vazia ou acima do limite")
    blob, _, size = codec["pack_traffic"](rows, sum(r[-1] for r in rows))
    require(len(blob) < size, "Sem ganho na amostra")
    print("Simulação em memória, linhas", len(rows), "JSON", size, "zlib", len(blob), "restauração exata OK")


def uninstall():
    if os.path.lexists(DROP):
        require(not DROP.is_symlink() and DROP.read_bytes() == CONFIG, "Drop-in desconhecido")
        DROP.unlink()
    ctl("daemon-reload")
    require(BIND not in prop(UNIT,"BindReadOnlyPaths"), "Revisar bind")
    if MODULE.exists() and not MODULE.is_symlink():
        require(b"def compact_traffic(" in MODULE.read_bytes(), "Módulo desconhecido")
        MODULE.unlink()
    print("Próximas execuções no modo original. Lotes anteriores preservados.")


def inspect(c, replay=False):
    c.execute("SELECT id,payload,digest,flows,nrows FROM orby_traffic_pack_v1 WHERE restored=0 "
              "ORDER BY id LIMIT 1 FOR UPDATE" if replay else
              "SELECT id,payload,digest,flows,nrows FROM orby_traffic_pack_v1 ORDER BY id DESC LIMIT 1")
    row = c.fetchone()
    if not row:
        return False
    seq, blob, digest, count, n = row
    rows = codec["unpack_traffic"](blob, digest, count)
    require(len(rows) == n, "Quantidade divergente")
    if replay:
        require(all(not r[2] and float(r[8]).is_integer() and float(r[9]).is_integer() for r in rows),
                "Revisar conteúdo do lote")
        require(scalar(c, "SELECT COUNT(*) FROM orby_traffic_pack_v1 p JOIN orby_ingested_files f "
                       "ON f.source='huawei' AND f.file_name=BINARY p.file_name AND f.file_size=p.file_size "
                       "AND f.file_mtime_ns=p.mtime_ns AND f.flow_count=p.flows WHERE p.id=%s",(seq,)) == 1,
                "Checkpoint divergente")
        from fmn_filters.mysql_sink import FLOW_SQL
        for i in range(0,n,500):
            c.executemany(FLOW_SQL, rows[i:i+500])
        c.execute("UPDATE orby_traffic_pack_v1 SET restored=1 WHERE id=%s AND restored=0",(seq,))
        require(c.rowcount == 1, "Repetição detectada")
    else:
        print("Lote", seq, "linhas", n, "registros", count, "bytes compactados", len(blob), "integridade OK")
    return True


def grants(c, enable):
    has = scalar(c, "SELECT COUNT(*) FROM information_schema.TABLE_PRIVILEGES WHERE "
                 "TABLE_SCHEMA=DATABASE() AND TABLE_NAME=%s AND GRANTEE=%s AND PRIVILEGE_TYPE='INSERT'",
                 (TABLE, ACCOUNT))
    if enable and not has:
        c.execute("GRANT INSERT ON orbymon.orby_traffic_pack_v1 TO "+ACCOUNT)
    if not enable and has:
        c.execute("REVOKE INSERT ON orbymon.orby_traffic_pack_v1 FROM "+ACCOUNT)


def verify(c, start, ident, wait):
    deadline = time.monotonic()+wait
    while True:
        require(observer() == ident, "Observador alterado")
        require(BIND in prop(UNIT, "BindReadOnlyPaths") and DROP.read_bytes() == CONFIG,
                "Sobreposição ausente")
        if prop(UNIT, "ActiveState") == "failed":
            raise RuntimeError("Serviço de tráfego falhou")
        if scalar(c,"SELECT EXISTS(SELECT 1 FROM orby_traffic_pack_v1 WHERE id>%s "
                  "AND created_at>=UTC_TIMESTAMP()-INTERVAL 5 MINUTE)", (start,)):
            if prop(UNIT,"ActiveState") == "inactive" and prop(UNIT,"Result") == "success":
                require(inspect(c), "Sem lote")
                c.execute("SELECT COUNT(*),SUM(nrows),SUM(raw_bytes),SUM(packed_bytes) "
                          "FROM orby_traffic_pack_v1 WHERE restored=0")
                print("Lotes pendentes de eventual restauração, linhas, JSON e zlib em bytes", *c.fetchone())
                return
        require(time.monotonic()<deadline, "Sem nova rodada confirmada no prazo")
        time.sleep(4)


def action(db, mode):
    with db.cursor() as c:
        c.execute("SET SESSION time_zone='+00:00',max_statement_time=6,lock_wait_timeout=3,innodb_lock_wait_timeout=3")
        if mode == "rollback":
            uninstall()
            require(valid_table(c), "Arquivo não encontrado")
            grants(c, False)
            return
        if mode == "restore":
            require(valid_table(c) and BIND not in prop(UNIT,"BindReadOnlyPaths") and not DROP.exists()
                    and prop(UNIT,"ActiveState") in ("inactive","failed"), "Reverta e aguarde o intervalo entre rodadas")
            check_margin()
            require(hashlib.sha256(LIVE.with_name("mysql_sink.py").read_bytes()).hexdigest() == SINK,
                    "Sink divergente")
            sys.path.insert(0, str(HERE.parent/"src"))
            for i in range(10):
                db.begin()
                try:
                    found = inspect(c, True)
                    db.commit()
                except Exception:
                    db.rollback()
                    raise
                if not found:
                    break
            print("Lotes ainda compactados sem reaplicação",scalar(c,"SELECT COUNT(*) FROM orby_traffic_pack_v1 WHERE restored=0"))
            return
        ident = observer()
        if mode == "verify":
            require(valid_table(c), "Tabela ausente")
            verify(c,0,ident,60)
        else:
            preflight(c)
            simulate(c)
            if mode == "apply":
                if not valid_table(c):
                    c.execute(DDL)
                require(valid_table(c), "Tabela ausente")
                start = scalar(c,"SELECT COALESCE(MAX(id),0) FROM orby_traffic_pack_v1")
                until = int(time.time()) + 7*86400
                content = build(LIVE.read_bytes(), until)
                require(observer() == ident, "SOC alterado antes da aplicação")
                publish(MODULE, content)
                try:
                    grants(c, True)
                    publish(DROP, CONFIG)
                    ctl("daemon-reload")
                    verify(c,start,ident,200)
                    print("Compactação temporária até",datetime.fromtimestamp(until, timezone.utc),"UTC ou reboot")
                except BaseException:
                    uninstall()
                    grants(c, False)
                    raise
        require(ident == observer(), "Revisar execução SOC")
        print(mode,"OK. Observador preservado.")


def main():
    import pymysql
    parser = argparse.ArgumentParser()
    parser.add_argument("action",choices=["check","apply","verify","rollback","restore"])
    mode = parser.parse_args().action
    require(os.geteuid()==0, "Execute como root")
    with open("/run/orbyflow-traffic-pack.lock","a") as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        db = pymysql.connect(unix_socket="/run/mysqld/mysqld.sock",user="root",database="orbymon",
                             connect_timeout=4,read_timeout=12,charset="utf8mb4",autocommit=True)
        try:
            action(db, mode)
        finally:
            db.close()


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print("Interrompido",type(exc).__name__,str(exc) if type(exc)==RuntimeError else
              exc.args[0] if exc.args and isinstance(exc.args[0],int) else "-")
        sys.exit(1)
