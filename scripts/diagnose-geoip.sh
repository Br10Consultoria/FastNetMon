#!/usr/bin/env bash
# Diagnostico somente leitura, sem mostrar chaves ou senhas.
set -euo pipefail
BASE="$(cd "$(dirname "$0")/.." && pwd)"
echo "=== GEOIP: arquivos e permissoes ==="
ls -lh /var/lib/orbymon/geoip/*.mmdb 2>/dev/null || true
echo "=== SERVICO F2 ==="
systemctl show orbymon-ip-huawei.service -p User -p EnvironmentFiles
systemctl is-active orbymon-ip-huawei.timer || true
echo "=== TESTE COMO USUARIO ORBYMON ==="
runuser -u orbymon -- env PYTHONPATH="$BASE/src" "$BASE/.venv/bin/python" - <<'PY'
from pathlib import Path
from fmn_filters.admin.config_store import read_env
from fmn_filters.enrichment import Enricher
env=read_env(Path("/etc/orbymon/ip-analytics.env"))
a=env.get("ORBYMON_ASN_MMDB")
c=env.get("ORBYMON_CITY_MMDB")
print("ASN configurado:",a or "NAO")
print("City configurado:",c or "NAO")
try:
    e=Enricher(a,c)
    for ip in ("8.8.8.8","1.1.1.1","2001:4860:4860::8888"):
        print(ip,e.lookup(ip))
    e.close()
except Exception as exc:
    print("Falha GeoIP:",type(exc).__name__,str(exc))
PY
echo "=== COBERTURA MARIADB (ULTIMA HORA) ==="
mariadb -t orbymon <<'SQL'
SET STATEMENT max_statement_time=20 FOR
SELECT COUNT(*) pares, SUM(src_asn>0) src_asn, SUM(src_asn_name<>'') src_nome,
SUM(src_country<>'') src_pais, SUM(src_latitude IS NOT NULL AND src_longitude IS NOT NULL) src_coord,
SUM(dst_asn>0) dst_asn, SUM(dst_asn_name<>'') dst_nome,
SUM(dst_country<>'') dst_pais, SUM(dst_latitude IS NOT NULL AND dst_longitude IS NOT NULL) dst_coord
FROM orby_ip_pairs_minute WHERE source='huawei' AND bucket_utc>=UTC_TIMESTAMP()-INTERVAL 1 HOUR;
SELECT COUNT(*) interfaces FROM orby_interface_names WHERE source='huawei';
SELECT COUNT(*) paises FROM orby_country_names;
SQL
echo "=== COBERTURA CLICKHOUSE (ULTIMA HORA) ==="
PYTHONPATH="$BASE/src" "$BASE/.venv/bin/python" - <<'PY'
from pathlib import Path
from fmn_filters.admin.config_store import read_env
from fmn_filters.clickhouse import Client
p=Path("/etc/orbymon/clickhouse-reader.env")
if p.exists():
    try:
        c=Client.from_env(read_env(p))
        print(c.query("SELECT count() pares,countIf(src_asn>0) src_asn,countIf(src_asn_name!='') src_nome,countIf(src_country!='') src_pais,countIf(isNotNull(src_latitude) AND isNotNull(src_longitude)) src_coord,countIf(dst_asn>0) dst_asn,countIf(dst_asn_name!='') dst_nome,countIf(dst_country!='') dst_pais,countIf(isNotNull(dst_latitude) AND isNotNull(dst_longitude)) dst_coord FROM "+c.database+".orby_ip_pairs_minute WHERE source='huawei' AND bucket_utc>=now()-INTERVAL 1 HOUR"))
        print(c.query("SELECT count() interfaces FROM "+c.database+".orby_interface_names WHERE source='huawei'"))
        print(c.query("SELECT count() paises FROM "+c.database+".orby_country_names"))
    except Exception as e:
        print("Falha ClickHouse:",type(e).__name__)
else:
    print("ClickHouse reader nao configurado")
PY
echo "=== LOG F2 ==="
journalctl -u orbymon-ip-huawei.service -n 20 --no-pager
