-- C2 e botnets: clientes conversando com IPs de listas publicas de ameacas (fmn_filters.threat_intel).
SET NAMES utf8mb4;
CREATE TABLE IF NOT EXISTS orby_threat_hits (
 cpe_ip VARCHAR(45) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,     -- assinante (CGNAT) ou IP do cliente
 remote_ip VARCHAR(45) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,  -- IP listado
 protocol VARCHAR(12) CHARACTER SET ascii NOT NULL,
 remote_port SMALLINT UNSIGNED NOT NULL DEFAULT 0,
 public_ip VARCHAR(45) CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT '',
 scope VARCHAR(16) NOT NULL DEFAULT '',
 pool VARCHAR(64) NOT NULL DEFAULT '',
 category VARCHAR(12) NOT NULL,                                          -- bot | reputacao
 sources VARCHAR(255) NOT NULL DEFAULT '',
 listed_port SMALLINT UNSIGNED NOT NULL DEFAULT 0,
 malware VARCHAR(120) NOT NULL DEFAULT '',
 first_seen DATETIME NOT NULL,
 last_seen DATETIME NOT NULL,
 flows BIGINT UNSIGNED NOT NULL DEFAULT 0,
 packets DOUBLE NOT NULL DEFAULT 0,
 bytes DOUBLE NOT NULL DEFAULT 0,
 PRIMARY KEY (cpe_ip, remote_ip, protocol, remote_port),
 INDEX ix_threat_last (last_seen),
 INDEX ix_threat_cat_last (category, last_seen),
 INDEX ix_threat_remote (remote_ip)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS orby_threat_sources (
 name VARCHAR(32) NOT NULL PRIMARY KEY,
 label VARCHAR(80) NOT NULL,
 category VARCHAR(12) NOT NULL,
 last_run DATETIME NULL,
 last_ok DATETIME NULL,
 entries INT UNSIGNED NOT NULL DEFAULT 0,
 status VARCHAR(8) NOT NULL DEFAULT '',
 error VARCHAR(255) NOT NULL DEFAULT ''
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Evidencia passiva de IP EXTERNO listado falando com endereco local (direcao IN).
-- Nunca equivale automaticamente a ataque nem informa assinante CGNAT.
CREATE TABLE IF NOT EXISTS orby_threat_inbound (
 target_ip VARCHAR(45) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 remote_ip VARCHAR(45) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 protocol VARCHAR(12) CHARACTER SET ascii NOT NULL,
 remote_port SMALLINT UNSIGNED NOT NULL DEFAULT 0,
 scope VARCHAR(16) NOT NULL DEFAULT '',
 pool VARCHAR(64) NOT NULL DEFAULT '',
 category VARCHAR(12) NOT NULL,
 sources VARCHAR(255) NOT NULL DEFAULT '',
 malware VARCHAR(120) NOT NULL DEFAULT '',
 first_seen DATETIME NOT NULL,
 last_seen DATETIME NOT NULL,
 flows BIGINT UNSIGNED NOT NULL DEFAULT 0,
 packets DOUBLE NOT NULL DEFAULT 0,
 bytes DOUBLE NOT NULL DEFAULT 0,
 PRIMARY KEY (target_ip, remote_ip, protocol, remote_port),
 INDEX ix_threat_inbound_last (last_seen),
 INDEX ix_threat_inbound_remote (remote_ip),
 INDEX ix_threat_inbound_target (target_ip)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Deduplicacao por destinatario e evento C2 privado; tokens/chats nunca persistidos.
CREATE TABLE IF NOT EXISTS orby_threat_c2_notify_state (
 recipient_hash CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 case_hash CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 last_bucket DATETIME(6) NOT NULL,
 sent_at DATETIME(6) NOT NULL,
 PRIMARY KEY(recipient_hash, case_hash),
 INDEX ix_c2_notify_sent(sent_at)
) ENGINE=InnoDB;

-- Evidencia privada e restrita: apenas tuplas C2/reputacao observadas no Huawei
-- e correlacionadas com NETMAP gerenciado vigente. Nenhuma porta privada inferida.
CREATE DATABASE IF NOT EXISTS orbymon_private CHARACTER SET utf8mb4;
CREATE TABLE IF NOT EXISTS orbymon_private.orby_threat_netmap_evidence (
 event_id CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 private_ip VARCHAR(45) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 public_ip VARCHAR(45) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 public_port SMALLINT UNSIGNED NOT NULL,
 remote_ip VARCHAR(45) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 remote_port SMALLINT UNSIGNED NOT NULL DEFAULT 0,
 protocol VARCHAR(12) CHARACTER SET ascii NOT NULL,
 category VARCHAR(12) NOT NULL,
 sources VARCHAR(255) NOT NULL DEFAULT '',
 malware VARCHAR(120) NOT NULL DEFAULT '',
 if_index BIGINT UNSIGNED NOT NULL,
 first_seen DATETIME(6) NOT NULL,
 last_seen DATETIME(6) NOT NULL,
 bytes_est DOUBLE NOT NULL DEFAULT 0,
 packets_est DOUBLE NOT NULL DEFAULT 0,
 mapping_effective_utc DATETIME(6) NOT NULL,
 PRIMARY KEY(event_id),
 INDEX ix_threat_netmap_last(last_seen),
 INDEX ix_threat_netmap_private(private_ip,last_seen),
 INDEX ix_threat_netmap_remote(remote_ip,last_seen)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
-- Exponha somente as correlacoes de ameaca, nunca todas as regras NETMAP.
CREATE OR REPLACE SQL SECURITY DEFINER VIEW orbymon.orby_threat_netmap_view AS
SELECT private_ip,public_ip,public_port,remote_ip,remote_port,protocol,
 category,sources,malware,if_index,first_seen,last_seen,bytes_est,packets_est,
 mapping_effective_utc
FROM orbymon_private.orby_threat_netmap_evidence;
