-- Visualizações pessoais reutilizáveis da Análise avançada, sem alarmes nem mitigação.
-- Período relativo usa minutos; "custom" guarda início/fim UTC.
SET NAMES utf8mb4;
CREATE TABLE IF NOT EXISTS orby_analysis_views (
  id INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  username VARCHAR(40) NOT NULL,
  name VARCHAR(80) NOT NULL,
  expr TEXT NOT NULL,
  mode VARCHAR(24) NOT NULL DEFAULT 'dstip',
  sort_by VARCHAR(16) NOT NULL DEFAULT 'bytes',
  row_limit SMALLINT UNSIGNED NOT NULL DEFAULT 20,
  period VARCHAR(12) NOT NULL DEFAULT '60',
  tz VARCHAR(64) NOT NULL DEFAULT 'America/Bahia',
  start_utc DATETIME NULL,
  end_utc DATETIME NULL,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  UNIQUE KEY uq_analysis_user_name (username, name),
  KEY ix_analysis_user_recent (username, updated_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Guarda somente a ultima captura por operador, para anexar ao preset
-- quando o usuario salvar a visualizacao. Sem consultas nfdump em GET.
ALTER TABLE orby_analysis_views
  ADD COLUMN IF NOT EXISTS snapshot_json LONGTEXT NULL;

CREATE TABLE IF NOT EXISTS orby_analysis_recent (
  username VARCHAR(40) NOT NULL PRIMARY KEY,
  query_signature CHAR(64) NOT NULL,
  snapshot_json LONGTEXT NOT NULL,
  updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
