"""Avalia amostras rotuladas manualmente de uma matriz SOC exportada.

SOMENTE leitura de arquivos locais. Os rotulos NAO sao inferidos da
quantidade de portas, da reputacao ou de outros detectores NetStream.
Nao calcula recall/FN fora dos candidatos pre-selecionados.
"""
from __future__ import annotations

import argparse
import csv
import json
from collections import Counter
from pathlib import Path

REQUIRED = ("direction", "kind", "protocol", "network", "ip", "verdict")
ALLOWED = ("attack", "benign", "inconclusive")
REVIEW = frozenset(("REVISAO_PRIORITARIA_ENTRADA", "CORRELACAO_PARA_REVISAO"))


def identity(row):
    return tuple(str(row.get(k, "")).strip() for k in REQUIRED[:-1])


def evaluate(report, labels):
    if report.get("sources_truncated"):
        raise ValueError("Exportacao parcial; refazer por IP ou aumentar amostragem.")
    sources = report.get("sources")
    if not isinstance(sources, list) or len(sources) != report.get("sources_total"):
        raise ValueError("Relatorio incompleto; nao avaliar amostra parcial")
    mapping = {}
    for row in sources:
        key = identity(row)
        if key in mapping:
            raise ValueError("Identidade duplicada no relatorio")
        mapping[key] = row
    classified = {}
    for row in labels:
        key = identity(row)
        verdict = str(row.get("verdict", "")).strip().lower()
        if verdict not in ALLOWED or not all(key):
            raise ValueError("Rotulo invalido ou chave incompleta: " + str(key))
        if key in classified:
            raise ValueError("Rotulo duplicado: " + str(key))
        classified[key] = verdict
    matched = {key: label for key, label in classified.items() if key in mapping}
    counter = Counter(matched.values())
    reviewed_priority = [
        (key, value) for key, value in matched.items()
        if mapping[key]["review_class"] in REVIEW and value != "inconclusive"
    ]
    true_priority = sum(verdict == "attack" for _, verdict in reviewed_priority)
    false_priority = sum(verdict == "benign" for _, verdict in reviewed_priority)
    denom = true_priority + false_priority
    # Nao chama TP/FP de verdade absoluta sem validacao do procedimento humano.
    return {
        "candidate_sources": len(mapping),
        "labels_supplied": len(classified),
        "labels_matched": len(matched),
        "labels_not_in_candidates": len(classified) - len(matched),
        "reviewed_attack": counter["attack"],
        "reviewed_benign": counter["benign"],
        "reviewed_inconclusive": counter["inconclusive"],
        "priority_reviewed": denom,
        "priority_labeled_attack": true_priority,
        "priority_labeled_benign": false_priority,
        "reviewed_priority_positive_fraction": (
            round(true_priority / denom, 4) if denom else None),
        "full_precision": None,
        "recall": None,
        "false_negative_rate": None,
        "notes": [
            "Taxa calculada somente sobre candidatos priorizados e rotulados "
            "com base em revisao humana; nao estima precisao de producao.",
            "Casos sem deteccao nao foram amostrados: recall e taxa de falsos "
            "negativos permanecem desconhecidos.",
            "Rotulos ausentes e inconclusivos nao sao interpretados como benignos.",
            "Amostra escolhida manualmente pode sofrer vies de selecao.",
            "IP publico CGNAT nao equivale a um assinante.",
        ],
        "read_only": True,
    }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--report", required=True,
                   help="Caminho do JSON exportado por soc_evidence_matrix --json")
    p.add_argument("--labels", required=True, help="CSV manual com colunas: " +
                   ",".join(REQUIRED))
    p.add_argument("--json", action="store_true")
    args = p.parse_args()
    report = json.loads(Path(args.report).read_text(encoding="utf-8"))
    with Path(args.labels).open(encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        if not reader.fieldnames or any(field not in reader.fieldnames for field in REQUIRED):
            p.error("CSV exige colunas: " + ",".join(REQUIRED))
        rows = list(reader)
        if len(rows) > 2000:
            p.error("Mais de 2000 rotulos")
    result = evaluate(report, rows)
    if args.json:
        print(json.dumps(result, ensure_ascii=False))
    else:
        print("ORBYFLOW SOC | AVALIACAO DE AMOSTRA ROTULADA")
        for k, v in result.items():
            if k != "notes":
                print("%s=%s" % (k, v))
        for note in result["notes"]:
            print("LIMITE: " + note)
        print("Nao modifica o banco, a rede, Telegram ou os detectores.")


if __name__ == "__main__":
    main()
