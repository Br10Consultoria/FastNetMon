CREATE TABLE IF NOT EXISTS orby_f2_outbox (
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
    UNIQUE KEY uq_source_file (source,file_name),
    KEY ix_pending (source,state,id)
) ENGINE=InnoDB;
