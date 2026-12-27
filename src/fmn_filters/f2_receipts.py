"""Verificacao de lotes F2 sem reenvio automatico."""

import re
from collections import Counter

from .clickhouse import PAIRS_COLUMNS, encode_rows


def payload_lines(data):

    if not data:
        return []

    if not data.endswith(b"\n"):
        raise ValueError("Payload F2 incompleto")

    return data.split(b"\n")[:-1]


def tagged_payload(data, token):

    if not re.fullmatch(r"[A-Za-z0-9:._-]+", token):
        raise ValueError("Token F2 invalido")

    tag = token.encode("ascii")

    return b"".join(
        line + b"\t" + tag + b"\n"
        for line in payload_lines(data)
    )


def canonical(data):

    result = Counter()

    floats = {17, 18, 19, 20, 21, 22}

    for line in payload_lines(data):

        fields = line.split(b"\t")

        if len(fields) != len(PAIRS_COLUMNS):
            raise ValueError("Quantidade de colunas invalida")

        row = tuple(
            float(value)
            if i in floats and value != b"\\N"
            else value
            for i, value in enumerate(fields)
        )

        result[row] += 1

    return result


def verify(ch, token, count, data):

    expected = canonical(data)

    if sum(expected.values()) != count:
        raise RuntimeError("Quantidade esperada invalida")

    sql = (
        "SELECT " + ",".join(PAIRS_COLUMNS)
        + " FROM orby_ip_pairs_minute"
        + " WHERE f2_batch_token={token:String}"
        + " LIMIT {cap:UInt64}"
    )

    rows = ch.query(
        sql,
        params={
            "token": token,
            "cap": count + 1
        },
        settings={"max_execution_time": 8}
    )

    if len(rows) != count:
        return False

    actual = encode_rows(
        [
            tuple(r[k] for k in PAIRS_COLUMNS)
            for r in rows
        ]
    )

    return canonical(actual) == expected
