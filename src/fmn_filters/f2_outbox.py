"""Fila transacional F2, sem descarte silencioso."""

import os
import gzip
import json
import hashlib
import time

from .clickhouse import Client, Sink
from .clickhouse import PAIRS_COLUMNS, encode_rows
from .f2_receipts import tagged_payload, verify


def enabled(source):
    return (
        source == "huawei"
        and os.getenv("ORBYMON_F2_OUTBOX") == "1"
    )


def stage(cur, source, path, st, rows):
    # A chamada ocorre antes do commit do importador.
    # Nao realizar commit nesta funcao.

    payload = encode_rows(rows)
    digest = hashlib.sha256(payload).hexdigest()
    compressed = gzip.compress(payload, compresslevel=1)

    token = "pairs:" + Sink.token(
        source, path.name,
        st.st_size, st.st_mtime_ns
    )

    cur.execute("""
        INSERT INTO orby_f2_outbox
        (
            source,file_name,token,row_count,
            payload,payload_sha256,created_at,delivery_version
        )
        VALUES (%s,%s,%s,%s,%s,%s,UTC_TIMESTAMP(),2)
    """, (
        source,
        path.name,
        token,
        len(rows),
        compressed,
        digest
    ))

    from .batch_manifest import persist
    persist(cur,"f2",source,path,rows)



def verify_manifest(ch, token, manifest):

    if manifest is None:
        return 0

    from .batch_manifest import verify as verify_batch

    expected = json.loads(manifest)

    started = time.monotonic()

    if not verify_batch(
        ch, "f2", token, expected
    ):
        raise RuntimeError("manifest_mismatch")

    print(
        "MANIFEST_VERIFIED",
        "pipeline=f2",
        f"minutes={len(expected)}",
        f"seconds={time.monotonic()-started:.4f}",
        flush=True
    )

    return 1


def drain(db, source, max_batches=12):

    if not enabled(source):
        return 0

    ch = Client.from_env(timeout=12)

    if ch is None:
        print(
            "F2_OUTBOX=PENDING reason=no_clickhouse",
            flush=True
        )
        return 0

    assert ch.database == "orbyflow"
    assert ch.user == "orbyflow_writer"

    delivered = 0
    started = time.monotonic()

    for _ in range(max_batches):

        if time.monotonic() - started > 12:
            break

        with db.cursor() as cur:

            cur.execute("""
                SELECT id,token,state,row_count,
                       payload,payload_sha256,delivery_version,minute_manifest
                FROM orby_f2_outbox
                WHERE source=%s
                  AND state IN ('pending','sending')
                ORDER BY id
                LIMIT 1
                FOR UPDATE
            """, (source,))

            row = cur.fetchone()

            if row is None:
                db.commit()
                break

            ident,token,state,count,payload,digest,version,manifest = row

            data = gzip.decompress(bytes(payload))

            if hashlib.sha256(data).hexdigest() != digest:
                db.rollback()
                raise RuntimeError("Integridade do lote invalida")

            if version != 2:
                db.rollback()
                print("F2_OUTBOX=REVIEW_REQUIRED",
                      f"id={ident}",
                      "reason=legacy_batch", flush=True)
                break

            if state == "sending":

                db.rollback()

                try:
                    complete = verify(ch, token, count, data)

                    if complete:
                        manifest_ok = verify_manifest(
                            ch, token, manifest
                        )
                except Exception as exc:
                    print("F2_OUTBOX=REVIEW_REQUIRED",
                          f"id={ident}",
                          f"error={type(exc).__name__}",
                          flush=True)
                    break

                if not complete:
                    print("F2_OUTBOX=REVIEW_REQUIRED",
                          f"id={ident}",
                          "reason=unconfirmed_or_partial_batch",
                          flush=True)
                    break

                cur.execute("""
                    UPDATE orby_f2_outbox
                    SET state='delivered',
                        payload=NULL,
                        delivered_at=UTC_TIMESTAMP(),
                        manifest_verified_at=IF(%s=1,UTC_TIMESTAMP(),NULL)
                    WHERE id=%s AND state='sending'
                      AND delivery_version=2
                """, (manifest_ok, ident))

                if cur.rowcount != 1:
                    db.rollback()
                    raise RuntimeError(
                        "Falha na confirmacao recuperada"
                    )

                db.commit()
                delivered += 1

                print("F2_OUTBOX=RECONCILED",
                      f"id={ident}",
                      f"rows={count}",
                      flush=True)

                continue

            cur.execute("""
                UPDATE orby_f2_outbox
                SET state='sending',
                    attempted_at=UTC_TIMESTAMP()
                WHERE id=%s AND state='pending'
            """, (ident,))

            if cur.rowcount != 1:
                db.rollback()
                raise RuntimeError(
                    "Nao foi possivel reservar lote"
                )

        # Registra a tentativa antes de enviar.
        db.commit()

        try:

            if count:
                sql = (
                    "INSERT INTO "
                    "orbyflow.orby_ip_pairs_minute ("
                    + ",".join(PAIRS_COLUMNS)
                    + ",f2_batch_token) FORMAT TabSeparated"
                )

                ch._send(
                    sql,
                    settings={
                        "insert_deduplication_token": token,
                        "async_insert": 0
                    },
                    data=tagged_payload(data, token)
                )

            manifest_ok = verify_manifest(
                ch, token, manifest
            )

        except Exception as exc:

            # Nao reenviar automaticamente um lote
            # cujo resultado possa ser incerto.
            print(
                "F2_OUTBOX=REVIEW_REQUIRED",
                f"id={ident}",
                f"error={type(exc).__name__}",
                flush=True
            )
            break

        with db.cursor() as cur:

            cur.execute("""
                UPDATE orby_f2_outbox
                SET state='delivered',
                    payload=NULL,
                    delivered_at=UTC_TIMESTAMP(),
                        manifest_verified_at=IF(%s=1,UTC_TIMESTAMP(),NULL)
                WHERE id=%s AND state='sending'
            """, (manifest_ok, ident))

            if cur.rowcount != 1:
                db.rollback()
                raise RuntimeError(
                    "Falha ao confirmar lote"
                )

        db.commit()
        delivered += 1

        print(
            "F2_OUTBOX=DELIVERED",
            f"id={ident}",
            f"rows={count}",
            flush=True
        )

    return delivered
