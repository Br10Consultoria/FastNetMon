CREATE TABLE IF NOT EXISTS orby_f4_outbox (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    source VARCHAR(32) NOT NULL,
    file_name VARCHAR(64) NOT NULL,
    token VARCHAR(255) NOT NULL,
    state ENUM('pending','sending','delivered')
        NOT NULL DEFAULT 'pending',
    row_count INT UNSIGNED NOT NULL,
    payload LONGBLOB NULL,
    payload_sha256 CHAR(64) NOT NULL,
    created_at DATETIME NOT NULL,
    attempted_at DATETIME NULL,
    delivered_at DATETIME NULL,
    delivery_version TINYINT UNSIGNED NOT NULL DEFAULT 1,
    minute_manifest LONGTEXT NULL,
    manifest_verified_at DATETIME NULL,
    UNIQUE KEY uq_source_file (source,file_name),
    KEY ix_pending (source,state,id)
) ENGINE=InnoDB;

-- A versao 1 e intencional para lotes antigos; stage() registra 2 explicitamente.
ALTER TABLE orby_f4_outbox
    ADD COLUMN IF NOT EXISTS delivery_version TINYINT UNSIGNED NOT NULL DEFAULT 1,
    ADD COLUMN IF NOT EXISTS minute_manifest LONGTEXT NULL,
    ADD COLUMN IF NOT EXISTS manifest_verified_at DATETIME NULL;
