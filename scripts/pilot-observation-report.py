"""Confere uma execução do observador de oito dias usando apenas o journal."""
import argparse
from datetime import datetime, timedelta
import re
import subprocess
import sys

UNIT = "orbyflow-soc-observer.service"
TOTAL = 8*1440
LINE = re.compile(r"SOC UTC=(\S+) ciclo=(\d+) equivalentes=18/18 com_fluxo=(\d+) "
                  r"sem_limite=\[([\d, ]*)\] historico=36=(\d+)/147 sequencias=\[[\d, ]*\]")


def inspect(lines):
    first = first_limit = None
    ready = full = cycle = 0
    for line in lines:
        match = LINE.fullmatch(line)
        if not match:
            raise ValueError("Interrupção ou registro SOC inesperado após o ciclo "+str(cycle))
        stamp, number, flows, pending, count = match.groups()
        when = datetime.strptime(stamp,"%Y-%m-%dT%H:%M")
        first = first or when
        cycle += 1
        if int(number)!=cycle or when!=first+timedelta(minutes=cycle-1) or cycle>TOTAL or int(flows)>18:
            raise ValueError("Sequência incompleta ou divergente no ciclo "+str(cycle))
        expected = sum(max(0,min(21,cycle-1440*d+10)) for d in range(1,8))
        missing = {int(x) for x in pending.split(",")} if pending else set()
        if int(count)!=expected or (expected<40 and 36 not in missing):
            raise ValueError("Cobertura incompatível no ciclo "+str(cycle))
        if 36 not in missing and first_limit is None:
            first_limit = when
        ready += 36 not in missing
        full += expected==147 and not missing
    if not cycle:
        raise ValueError("Sem ciclos no journal desta execução.")
    print(f"UTC {first} até {when}. Ciclos contínuos com paridade 18/18: {cycle}/{TOTAL}.")
    print(f"Regra 36: {count}/147. Ciclos com limite: {ready}. Cobertura plena e todos os limites: {full}.")
    print("Regras sem limite no último ciclo:", sorted(missing) or "nenhuma")
    if first_limit:
        print("Primeiro limite observado da regra 36 em UTC:", first_limit)
    elif expected < 40:
        print("Regra 36 aguarda 40 referências e média positiva. Primeiro minuto elegível em UTC:",
              first + timedelta(minutes=2*1440+8))
    else:
        print("Regra 36 sem limite apesar da quantidade de referências. Confira a média e a cobertura.")
    print("Último minuto previsto em UTC:", first + timedelta(minutes=TOTAL-1))
    return cycle==TOTAL and full>0 and not missing


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--invocation",help="InvocationID registrado no início do observador")
    args = parser.parse_args()
    ident = args.invocation or subprocess.check_output(
        ["systemctl","show",UNIT,"-p","InvocationID","--value"],text=True,timeout=10).strip()
    if not re.fullmatch("[0-9a-f]{32}",ident):
        raise ValueError("Informe --invocation com o identificador da execução.")
    lines = subprocess.check_output(["journalctl","--no-pager","-q","-o","cat","--grep=^SOC ",
                                     "_SYSTEMD_UNIT="+UNIT,"_SYSTEMD_INVOCATION_ID="+ident],
                                    text=True,timeout=60).splitlines()
    if not inspect(lines):
        print("PENDENTE. A cobertura ainda não permite encerrar a observação.")
        return 2
    print("Observação concluída. Requer revisão dos demais critérios de liberação.")
    return 0


if __name__=="__main__":
    try:
        sys.exit(main())
    except (ValueError,subprocess.SubprocessError) as exc:
        sys.exit("Revisar journal e estado do observador. "+str(exc))
