-- Registro de revisoes SOC, distinto de alertas F4, Telegram e mitigacao.
-- Instalacao idempotente. Todos os instantes sao UTC (DATETIME sem fuso).
CREATE TABLE IF NOT EXISTS orby_soc_cases (
  case_id CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL PRIMARY KEY,
  ip VARCHAR(45) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  direction VARCHAR(3) CHARACTER SET ascii NOT NULL,
  protocol VARCHAR(3) CHARACTER SET ascii NOT NULL,
  port SMALLINT UNSIGNED NOT NULL,
  network VARCHAR(160) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
  kind VARCHAR(12) CHARACTER SET ascii NOT NULL,
  state VARCHAR(16) CHARACTER SET ascii NOT NULL DEFAULT 'new',
  first_seen_utc DATETIME NOT NULL,
  last_seen_utc DATETIME NOT NULL,
  observation_count INT UNSIGNED NOT NULL DEFAULT 0,
  last_preview_status VARCHAR(40) CHARACTER SET ascii NOT NULL,
  last_peers INT UNSIGNED NOT NULL DEFAULT 0,
  last_records BIGINT UNSIGNED NOT NULL DEFAULT 0,
  last_qualified_hours TINYINT UNSIGNED NOT NULL DEFAULT 0,
  review_note VARCHAR(500) NOT NULL DEFAULT '',
  reviewed_by VARCHAR(40) NOT NULL DEFAULT '',
  reviewed_at_utc DATETIME NULL,
  closed_at_utc DATETIME NULL,
  updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  INDEX ix_soc_cases_seen (last_seen_utc),
  INDEX ix_soc_cases_state (state,last_seen_utc)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS orby_soc_case_observations (
  case_id CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  bucket_end DATETIME NOT NULL,
  preview_status VARCHAR(40) CHARACTER SET ascii NOT NULL,
  peers INT UNSIGNED NOT NULL,
  slices INT UNSIGNED NOT NULL,
  records BIGINT UNSIGNED NOT NULL,
  qualified_hours TINYINT UNSIGNED NOT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY(case_id,bucket_end),
  INDEX ix_soc_observations_time (bucket_end),
  CONSTRAINT fk_soc_observations_case FOREIGN KEY (case_id)
    REFERENCES orby_soc_cases(case_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS orby_soc_case_decisions (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  case_id CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  old_state VARCHAR(16) CHARACTER SET ascii NOT NULL,
  new_state VARCHAR(16) CHARACTER SET ascii NOT NULL,
  actor VARCHAR(40) NOT NULL,
  note VARCHAR(500) NOT NULL DEFAULT '',
  decided_at_utc DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  INDEX ix_soc_decision_case (case_id,id),
  CONSTRAINT fk_soc_decisions_case FOREIGN KEY (case_id)
    REFERENCES orby_soc_cases(case_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
