CREATE TABLE IF NOT EXISTS orby_cgnat_outbound_windows (
 bucket_end DATETIME NOT NULL, if_index BIGINT UNSIGNED NOT NULL,
 state VARCHAR(24) NOT NULL, signals INT UNSIGNED NOT NULL,
 detail MEDIUMTEXT NOT NULL, checked_at DATETIME NOT NULL,
 PRIMARY KEY(bucket_end,if_index)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Compact public-facing signal index; no source ports or private NAT mappings.
CREATE TABLE IF NOT EXISTS orby_cgnat_signal_summary (
 bucket_end DATETIME NOT NULL, if_index BIGINT UNSIGNED NOT NULL,
 src_ip VARCHAR(45) NOT NULL, protocol VARCHAR(20) NOT NULL,
 severity VARCHAR(12) NOT NULL, category VARCHAR(80) NOT NULL,
 peak_mbps DOUBLE NOT NULL, peak_pps DOUBLE NOT NULL,
 signals VARCHAR(512) NOT NULL,
 PRIMARY KEY(bucket_end,if_index,src_ip,protocol),
 KEY source_time(src_ip,bucket_end)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Expose only status fields (no raw JSON) to the dashboard.
CREATE OR REPLACE SQL SECURITY DEFINER VIEW orby_cgnat_window_status AS
SELECT bucket_end,if_index,state,signals,checked_at
FROM orby_cgnat_outbound_windows;

-- Restricted per-private-IP NETMAP analysis, not granted to Grafana.
CREATE DATABASE IF NOT EXISTS orbymon_private CHARACTER SET utf8mb4;
CREATE TABLE IF NOT EXISTS orbymon_private.orby_cgnat_private_windows (
 bucket_end DATETIME NOT NULL, if_index BIGINT UNSIGNED NOT NULL,
 detail MEDIUMTEXT NOT NULL,
 PRIMARY KEY(bucket_end,if_index)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS orbymon_private.orby_netmap_versions (
 id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
 effective_utc DATETIME(6) NOT NULL,
 created_by VARCHAR(80) NOT NULL,
 rule_count INT UNSIGNED NOT NULL,
 body MEDIUMTEXT NOT NULL,
 PRIMARY KEY(id), UNIQUE KEY effective_time(effective_utc)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Diversidade de portas públicas OBSERVADAS em 5 min pelo Huawei NetStream amostrado.
-- Não representa traduções NAT ativas nem esgotamento do CGNAT.
CREATE TABLE IF NOT EXISTS orbymon_private.orby_cgnat_port_activity (
 bucket_end DATETIME NOT NULL,
 if_index BIGINT UNSIGNED NOT NULL,
 private_ip VARCHAR(45) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 public_ip VARCHAR(45) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 protocol VARCHAR(4) CHARACTER SET ascii NOT NULL,
 distinct_ports INT UNSIGNED NOT NULL,
 allocated_ports INT UNSIGNED NOT NULL,
 observed_pct DECIMAL(6,2) NOT NULL,
 flow_records INT UNSIGNED NOT NULL,
 mapping_effective_utc DATETIME NOT NULL,
 PRIMARY KEY(bucket_end,if_index,private_ip,public_ip,protocol),
 INDEX ix_cgnat_ports_private(private_ip,bucket_end),
 INDEX ix_cgnat_ports_diversity(bucket_end,observed_pct)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE OR REPLACE SQL SECURITY DEFINER VIEW orbymon.orby_cgnat_port_activity_view AS
SELECT bucket_end,if_index,private_ip,public_ip,protocol,distinct_ports,
       allocated_ports,observed_pct,flow_records,mapping_effective_utc
FROM orbymon_private.orby_cgnat_port_activity;

-- Evidencias compactas de destinos: somente origens com >=20 portas de origem
-- distintas observadas. Ate seis destinos por IP privado/publico/protocolo.
-- Restrito ao painel autenticado, nao exposto no datasource Grafana.
CREATE TABLE IF NOT EXISTS orbymon_private.orby_cgnat_port_destinations (
 bucket_end DATETIME NOT NULL,
 if_index BIGINT UNSIGNED NOT NULL,
 private_ip VARCHAR(45) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 public_ip VARCHAR(45) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 protocol VARCHAR(4) CHARACTER SET ascii NOT NULL,
 remote_ip VARCHAR(45) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 remote_port SMALLINT UNSIGNED NOT NULL,
 distinct_ports INT UNSIGNED NOT NULL,
 flow_records INT UNSIGNED NOT NULL,
 bytes_est DOUBLE NOT NULL,
 packets_est DOUBLE NOT NULL,
 first_seen DATETIME NOT NULL,
 last_seen DATETIME NOT NULL,
 destinations_total INT UNSIGNED NOT NULL,
 public_ports_sample VARCHAR(96) CHARACTER SET ascii NOT NULL,
 tcp_flags_summary VARCHAR(256) CHARACTER SET ascii NOT NULL DEFAULT '',
 PRIMARY KEY(bucket_end,if_index,private_ip,public_ip,protocol,remote_ip,remote_port),
 INDEX ix_cgnat_port_dest_private(private_ip,bucket_end)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- MariaDB: migracao idempotente de instalacoes anteriores da tabela de destinos.
-- Mantem detalhes historicos existentes sem sobrescrever ou reprocessar janelas.
ALTER TABLE orbymon_private.orby_cgnat_port_destinations
 ADD COLUMN IF NOT EXISTS tcp_flags_summary VARCHAR(256)
 CHARACTER SET ascii NOT NULL DEFAULT '';

-- Notificacoes opcionais, uma por origem/faixa/protocolo/periodo, sem tokens.
CREATE TABLE IF NOT EXISTS orby_cgnat_port_notify_state (
 recipient_hash CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 case_hash CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 last_bucket DATETIME NOT NULL, sent_at DATETIME NOT NULL,
 PRIMARY KEY(recipient_hash,case_hash),
 INDEX ix_port_notify_sent(sent_at)
) ENGINE=InnoDB;
