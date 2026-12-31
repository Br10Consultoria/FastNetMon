"""Adaptador temporário anexado exclusivamente ao importador Huawei do piloto."""
import hashlib
import json
import math
import zlib
from datetime import datetime


class TrafficBatch:
    def __init__(self):
        self.rows = []

    def executemany(self, sql, rows):
        from .mysql_sink import FLOW_SQL
        if sql != FLOW_SQL:
            raise ValueError("sink diferente")
        self.rows.extend(rows)


def unpack_traffic(blob, digest, count):
    if hashlib.sha256(blob).digest() != digest:
        raise ValueError("checksum")
    decoder = zlib.decompressobj()
    data = decoder.decompress(blob, 16*1024**2)
    if not decoder.eof or decoder.unused_data:
        raise ValueError("tamanho ou formato")
    rows = []
    for row in json.loads(data):
        if (len(row) != 11 or not all(isinstance(row[i], str) for i in (0,2,3,5,6))
                or not all(type(row[i]) is int for i in (1,4,7,10))
                or not all(type(x) in (int,float) and math.isfinite(x) and x >= 0 for x in row[8:])
                or row[10] <= 0):
            raise ValueError("formato")
        rows.append((datetime.strptime(row[0], "%Y-%m-%d %H:%M:%S"), *row[1:]))
    if not rows or sum(r[10] for r in rows) != count:
        raise ValueError("contagem")
    return rows


def pack_traffic(rows, count):
    data = json.dumps(rows, default=str, ensure_ascii=False, allow_nan=False,
                      separators=(",", ":")).encode()
    blob = zlib.compress(data, 3)
    digest = hashlib.sha256(blob).digest()
    if len(blob) > 3*1024**2 or unpack_traffic(blob, digest, count) != rows:
        raise ValueError("restauração")
    return blob, digest, len(data)


def compact_traffic(cur, records, path, stat, count):
    from .mysql_sink import FLOW_SQL
    batch = TrafficBatch()
    process_file(records, batch)
    if not batch.rows:
        if count:
            raise ValueError("lote vazio")
        return
    blob, digest, size = pack_traffic(batch.rows, count)
    # Não misturar atualizações não comutativas de nome nem somas fracionárias.
    if any(r[2] or not float(r[8]).is_integer() or not float(r[9]).is_integer() for r in batch.rows):
        cur.executemany(FLOW_SQL, batch.rows)
        print("TRAFFIC_PACK original metadados ou frações", flush=True)
        return
    cur.execute("INSERT INTO orby_traffic_pack_v1 "
                "(file_name,file_size,mtime_ns,flows,nrows,raw_bytes,digest,payload,packed_bytes) "
                "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                (path.name, stat.st_size, stat.st_mtime_ns, count, len(batch.rows), size, digest, blob, len(blob)))
