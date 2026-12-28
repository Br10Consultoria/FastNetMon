"""Monitor de cobertura F2 e capacidade da fila.
Somente leitura: nao modifica checkpoints ou fluxos.
"""

import time
import shutil

from pathlib import Path
from datetime import datetime, timedelta, timezone

from .clickhouse import Client, Sink
from .mysql_sink import connection_from_env

ROOT = Path("/var/lib/orbymon/flows/huawei")

MIB = 1024 ** 2
GIB = 1024 ** 3

QUEUE_WARN = 128 * MIB
QUEUE_CRITICAL = 512 * MIB
DISK_MIN = 10 * GIB

SOURCE = "huawei"


def main():

    ch = Client.from_env(timeout=20)

    if ch is None:
        raise RuntimeError("ClickHouse indisponivel")

    # Janela alinhada de 10 minutos, com margem
    # adicional de quatro minutos para ingestao.
    cutoff = (int(time.time()) - 240) // 600 * 600

    begin = datetime.fromtimestamp(
        cutoff - 600, timezone.utc
    ).replace(tzinfo=None)

    end = datetime.fromtimestamp(
        cutoff, timezone.utc
    ).replace(tzinfo=None)

    expected = [
        datetime.fromtimestamp(t).strftime(
            "nfcapd.%Y%m%d%H%M%S"
        )
        for t in range(cutoff - 600, cutoff, 30)
    ]

    problems = []
    warming = False

    print("=== ORBYFLOW F2 COVERAGE ===")
    print("Janela UTC:", begin, "-", end)
    print("Modo: SOMENTE LEITURA")

    db = connection_from_env()

    try:

        with db.cursor() as cur:

            cur.execute("START TRANSACTION READ ONLY")

            print("\n=== CAPACIDADE DA FILA ===")

            cur.execute("""
                SELECT
                    state,
                    COUNT(*),
                    COALESCE(SUM(
                        OCTET_LENGTH(payload)
                    ),0),
                    COALESCE(MAX(
                        TIMESTAMPDIFF(
                            SECOND,created_at,UTC_TIMESTAMP()
                        )
                    ),0)
                FROM orby_f2_outbox
                WHERE source=%s
                  AND state IN ('pending','sending')
                GROUP BY state
            """, (SOURCE,))

            queue_bytes = 0
            queued = 0

            for state, count, size, age in cur.fetchall():

                size = int(size)
                queued += int(count)
                queue_bytes += size

                print(
                    f"Estado={state}",
                    f"Lotes={count}",
                    f"MiB={size/MIB:.3f}",
                    f"Idade_max_s={age}"
                )

                if int(age) > 300:
                    problems.append(
                        "Lotes aguardando ha mais de 5min"
                    )

            print("Lotes pendentes:", queued)
            print(f"Payload total MiB: {queue_bytes/MIB:.3f}")

            if queue_bytes >= QUEUE_CRITICAL:
                problems.append("Fila acima de 512 MiB")
            elif queue_bytes >= QUEUE_WARN:
                problems.append("Fila acima de 128 MiB")

            for folder in (
                "/var/lib/mysql",
                "/var/lib/orbymon"
            ):

                disk = shutil.disk_usage(folder)

                print(
                    f"Disco={folder}",
                    f"Livre_GiB={disk.free/GIB:.2f}"
                )

                if disk.free < DISK_MIN:
                    problems.append(
                        f"Espaco insuficiente: {folder}"
                    )

            print("\n=== COBERTURA DOS ARQUIVOS ===")

            cur.execute("""
                SELECT MIN(file_name)
                FROM orby_f2_outbox
                WHERE source=%s
                  AND delivery_version=2
            """, (SOURCE,))

            first = cur.fetchone()[0]

            required = [
                name for name in expected
                if first is not None and name >= first
            ]

            if len(required) != len(expected):
                warming = True

            print("Primeiro arquivo V2:", first)
            print("Arquivos por janela:", len(expected))
            print("Arquivos V2 avaliaveis:", len(required))

            confirmed = 0

            if required:

                cur.execute("""
                    SELECT
                        c.file_name,
                        c.file_size,
                        c.file_mtime_ns,
                        o.token,
                        o.state,
                        o.delivery_version
                    FROM orby_ip_ingested_files c
                    LEFT JOIN orby_f2_outbox o
                      ON o.source=c.source
                     AND o.file_name=c.file_name
                    WHERE c.source=%s
                      AND c.file_name BETWEEN %s AND %s
                """, (
                    SOURCE,
                    required[0],
                    required[-1]
                ))

                saved = {
                    row[0]: row
                    for row in cur.fetchall()
                }

                for name in required:

                    path = ROOT / name

                    if not path.is_file() or path.is_symlink():
                        problems.append(
                            "Arquivo ausente: " + name
                        )
                        continue

                    if name not in saved:
                        problems.append(
                            "Checkpoint ausente: " + name
                        )
                        continue

                    _, size, mtime, token, state, version = (
                        saved[name]
                    )

                    st = path.stat()

                    if (
                        int(size) != st.st_size
                        or int(mtime) != st.st_mtime_ns
                    ):
                        problems.append(
                            "Arquivo alterado: " + name
                        )
                        continue

                    expected_token = (
                        "pairs:" + Sink.token(
                            SOURCE,
                            name,
                            st.st_size,
                            st.st_mtime_ns
                        )
                    )

                    if (
                        token != expected_token
                        or state != "delivered"
                        or version != 2
                    ):
                        problems.append(
                            "Entrega nao confirmada: " + name
                        )
                        continue

                    confirmed += 1

            print("Arquivos V2 confirmados:", confirmed)

            print("\n=== EQUIVALENCIA POR MINUTO ===")

            t0 = time.perf_counter()

            cur.execute("""
                SET STATEMENT max_statement_time=15 FOR
                SELECT
                    bucket_utc,
                    SUM(flow_records),
                    SUM(total_packets),
                    SUM(total_bytes)
                FROM orby_ip_pairs_minute
                WHERE source=%s
                  AND bucket_utc >= %s
                  AND bucket_utc < %s
                GROUP BY bucket_utc
            """, (SOURCE, begin, end))

            maria = {
                str(at): (
                    int(flows),
                    float(packets),
                    float(nbytes)
                )
                for at,flows,packets,nbytes in cur.fetchall()
            }

            mt = time.perf_counter() - t0

            t0 = time.perf_counter()

            raw = ch.query("""
                SELECT
                    bucket_utc,
                    sum(flow_records) AS flows,
                    sum(total_packets) AS packets,
                    sum(total_bytes) AS bytes
                FROM orby_ip_pairs_minute
                WHERE source={source:String}
                  AND bucket_utc >= toDateTime(
                      {begin:String},'UTC')
                  AND bucket_utc < toDateTime(
                      {end:String},'UTC')
                GROUP BY bucket_utc
            """, params={
                "source": SOURCE,
                "begin": str(begin),
                "end": str(end)
            }, settings={
                "max_execution_time": 15
            })

            click = {
                str(r["bucket_utc"]): (
                    int(r["flows"]),
                    float(r["packets"]),
                    float(r["bytes"])
                )
                for r in raw
            }

            ct = time.perf_counter() - t0

            differences = 0

            for at in sorted(set(maria) | set(click)):

                if maria.get(at) != click.get(at):

                    differences += 1

                    print(
                        "DIVERGENCIA:",
                        at,
                        maria.get(at),
                        click.get(at)
                    )

            print("Minutos MariaDB:", len(maria))
            print("Minutos ClickHouse:", len(click))
            print("Minutos divergentes:", differences)

            print(
                "Fluxos MariaDB:",
                sum(v[0] for v in maria.values())
            )

            print(
                "Fluxos ClickHouse:",
                sum(v[0] for v in click.values())
            )

            print(f"Tempo MariaDB: {mt:.4f}s")
            print(f"Tempo ClickHouse: {ct:.4f}s")

            if differences:
                problems.append(
                    "Divergencia de metricas entre bancos"
                )

            if not maria:
                warming = True

    finally:

        db.rollback()
        db.close()

    print("\n=== RESULTADO FINAL ===")

    if problems:

        for problem in problems:
            print("ATENCAO:", problem)

        print("F2_COVERAGE=DEGRADED")
        return 2

    if warming:

        print("F2_COVERAGE=WARMING")
        print("Aguardando janela integral V2")

    else:

        print("F2_COVERAGE=PASS")

    print("Nenhum dado ou checkpoint alterado.")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
