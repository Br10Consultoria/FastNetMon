-- Separação por protocolo, preservando todas as notas TCP anteriores.
CREATE TABLE IF NOT EXISTS orby_udp_investigation_notes LIKE orby_investigation_notes;
CREATE TABLE IF NOT EXISTS orby_scan_notify_state (
 recipient_hash CHAR(64) CHARACTER SET ascii NOT NULL,
 case_hash CHAR(64) CHARACTER SET ascii NOT NULL,
 last_bucket DATETIME NOT NULL,
 sent_at DATETIME NOT NULL,
 PRIMARY KEY(recipient_hash,case_hash),
 INDEX ix_scan_notify_age(sent_at)
) ENGINE=InnoDB;
