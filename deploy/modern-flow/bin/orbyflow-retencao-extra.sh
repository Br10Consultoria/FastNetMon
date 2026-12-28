#!/usr/bin/env bash
set -Eeuo pipefail

MODE="${1:-run}"

TABELAS=(
  "orby_traffic_minute bucket_utc 7"
  "orby_attack_analysis event_time 7"
  "orby_attack_events event_time 7"
  "orby_filter_rule_samples bucket_utc 7"
  "orby_filter_incidents started_at 7"
  "orby_notify_incidents closed_at 7"
  "orby_ingested_files ingested_at 16"
)

if [[ "$MODE" != "--check" ]]; then
    exec 9>/run/lock/orbyflow-retencao-extra.lock
    if ! flock -n 9; then
        echo "Outra retencao complementar em execucao."
        exit 0
    fi
fi

echo "=== RETENCAO COMPLEMENTAR ORBYFLOW V2 ==="

declare -A ATIVA LOTE TOTAL

ERROS=0
TOTAL_GERAL=0

METADATA=$(timeout 10s mariadb \
    -N -B --connect-timeout=5 -e "
    SELECT TABLE_NAME,COLUMN_NAME
    FROM information_schema.COLUMNS
    WHERE TABLE_SCHEMA='orbymon'
      AND TABLE_NAME IN (
        'orby_traffic_minute',
        'orby_attack_analysis',
        'orby_attack_events',
        'orby_filter_rule_samples',
        'orby_filter_incidents',
        'orby_notify_incidents',
        'orby_ingested_files'
      );
")

tem_coluna() {
    grep -Fxq "$1"$'\t'"$2" <<< "$METADATA"
}

for item in "${TABELAS[@]}"; do
    read -r tabela coluna dias <<< "$item"

    ATIVA[$tabela]=0
    LOTE[$tabela]=1000
    TOTAL[$tabela]=0

    if ! tem_coluna "$tabela" "$coluna"; then
        echo "IGNORADA: $tabela (estrutura ausente)"
        continue
    fi

    if [[ "$tabela" == "orby_filter_incidents" ]]; then
        if ! tem_coluna "$tabela" status ||
           ! tem_coluna "$tabela" resolved_at; then
            echo "ERRO: protecao de incidentes indisponivel"
            ERROS=$((ERROS+1))
            continue
        fi
    fi

    ATIVA[$tabela]=1

    echo "VALIDADA: $tabela coluna=$coluna prazo=${dias}d"
done

if [[ "$MODE" == "--check" ]]; then
    echo "Validacao concluida. Nenhum registro excluido."
    exit "$ERROS"
fi

DEADLINE=$((SECONDS+70))

while (( SECONDS < DEADLINE )); do

    TRABALHO=0

    for item in "${TABELAS[@]}"; do

        (( SECONDS < DEADLINE )) || break

        read -r tabela coluna dias <<< "$item"

        [[ "${ATIVA[$tabela]}" == "1" ]] || continue

        TRABALHO=1
        lote="${LOTE[$tabela]}"
        condicao=""

        if [[ "$tabela" == "orby_filter_incidents" ]]; then
            condicao="AND status='resolved'
              AND resolved_at < UTC_TIMESTAMP() - INTERVAL 7 DAY"
        fi

        if [[ "$tabela" == "orby_notify_incidents" ]]; then
            condicao="AND closed_at IS NOT NULL"
        fi

        if resultado=$(timeout --kill-after=2s 10s \
            mariadb -N -B --connect-timeout=5 orbymon -e "
            SET SESSION time_zone='+00:00';
            SET SESSION innodb_lock_wait_timeout=3;
            SET SESSION lock_wait_timeout=3;
            SET SESSION max_statement_time=6;

            DELETE FROM \`$tabela\`
            WHERE \`$coluna\` <
                UTC_TIMESTAMP() - INTERVAL $dias DAY
                $condicao
            ORDER BY \`$coluna\`
            LIMIT $lote;

            SELECT ROW_COUNT();
        " 2>&1); then

            if [[ ! "$resultado" =~ ^[0-9]+$ ]]; then
                echo "ERRO: retorno inesperado em $tabela"
                ATIVA[$tabela]=0
                ERROS=$((ERROS+1))
                continue
            fi

            TOTAL[$tabela]=$((TOTAL[$tabela]+resultado))
            TOTAL_GERAL=$((TOTAL_GERAL+resultado))

            echo "$tabela: removidos=$resultado lote=$lote prazo=${dias}d"

            if (( resultado < lote )); then
                ATIVA[$tabela]=0
            fi

        else

            echo "AVISO: $tabela lote=$lote"
            echo "$resultado"

            if grep -Eq 'ERROR (1969|1205|1213)\b' \
                <<< "$resultado" && (( lote > 50 )); then

                if (( lote > 250 )); then
                    LOTE[$tabela]=250
                else
                    LOTE[$tabela]=50
                fi

                echo "RETRY: $tabela novo_lote=${LOTE[$tabela]}"

            else
                ATIVA[$tabela]=0
                ERROS=$((ERROS+1))

                echo "FALHA ISOLADA: $tabela"
            fi
        fi

        sleep 0.2

    done

    (( TRABALHO > 0 )) || break

done

echo "=== RESUMO DA RETENCAO ==="

PENDENTES=0

for item in "${TABELAS[@]}"; do
    read -r tabela coluna dias <<< "$item"

    echo "$tabela total_removidos=${TOTAL[$tabela]}"

    if [[ "${ATIVA[$tabela]}" == "1" ]]; then
        PENDENTES=$((PENDENTES+1))
    fi
done

echo "RETENCAO EXTRA: removidos=$TOTAL_GERAL pendentes=$PENDENTES erros=$ERROS"

if (( ERROS > 0 )); then
    exit 1
fi

echo "=== RETENCAO COMPLEMENTAR CONCLUIDA ==="
