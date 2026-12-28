"""Leitor analitico F2, somente SELECT, sem alterar eventos SOC."""

from datetime import datetime
from ipaddress import ip_address, summarize_address_range
import re

from .clickhouse import Client

TABLE = "orby_ip_pairs_minute"

CIDR = (
    r"\(LENGTH\(INET6_ATON\((src_ip|dst_ip)\)\)=%s"
    r" AND INET6_ATON\(\1\)"
    r" BETWEEN UNHEX\(%s\) AND UNHEX\(%s\)\)"
)

PATTERN = re.compile(CIDR + r"|%s")


def translate(sql, args):

    header = re.match(
        r"SET STATEMENT max_statement_time=([\d.]+) FOR ",
        sql
    )

    timeout = 10

    if header:
        timeout = max(1, min(15, int(float(header[1])+1)))
        sql = sql[header.end():]

    if (
        not sql.startswith("SELECT ")
        or TABLE not in sql
        or ";" in sql
    ):
        raise ValueError("Consulta F2 nao autorizada")

    sql = re.sub(
        r" FORCE INDEX \(ix_pairs_(src|dst)_time\)",
        "",
        sql
    )

    values = iter(args)
    params = {}

    def bind(value, kind):

        key = "p" + str(len(params))

        params[key] = value

        return "{" + key + ":" + kind + "}"

    def replacement(match):

        col = match.group(1)

        if col:

            size = int(next(values))
            begin = ip_address(bytes.fromhex(next(values)))
            end = ip_address(bytes.fromhex(next(values)))

            assert len(begin.packed) == size

            nets = list(summarize_address_range(begin,end))

            assert len(nets) == 1

            param = bind(str(nets[0]),"String")

            family = (
                "isIPv4String" if size == 4
                else "isIPv6String"
            )

            return (
                f"({family}({col}) AND "
                f"isIPAddressInRange({col},{param}))"
            )

        value = next(values)

        if isinstance(value,datetime):

            param = bind(
                value.strftime("%Y-%m-%d %H:%M:%S"),
                "String"
            )

            return f"toDateTime({param},'UTC')"

        if isinstance(value,int):
            return bind(value,"Int64")

        if isinstance(value,str):
            return bind(value,"String")

        raise TypeError("Parametro F2 invalido")

    sql = PATTERN.sub(replacement,sql)

    sentinel = object()

    assert next(values,sentinel) is sentinel

    return sql,params,timeout


def read(sql,args=(), *, env=None):

    query,params,timeout = translate(sql,args)

    client = Client.from_env(env=env,timeout=timeout+3)

    if client is None:
        raise RuntimeError("ClickHouse indisponivel")

    records = client.query(
        query,
        params=params,
        settings={
            "max_execution_time":timeout,
            "max_result_rows":5002,
            "result_overflow_mode":"throw",
            "enable_positional_arguments":1,
            "max_threads":4
        }
    )

    result = []

    for record in records:

        row = []

        for key,value in record.items():

            if (
                isinstance(value,str)
                and any(
                    name in key.lower()
                    for name in (
                        "bucket_utc",
                        "first_seen",
                        "last_seen"
                    )
                )
            ):
                value = datetime.fromisoformat(value)

            row.append(value)

        result.append(tuple(row))

    return result
