-- Suspeitas comportamentais passivas, separadas de eventos DDoS e mitigacao.
CREATE TABLE IF NOT EXISTS orby_scan_windows (
 bucket_end DATETIME NOT NULL PRIMARY KEY,
 observed INT UNSIGNED NOT NULL,
 signals INT UNSIGNED NOT NULL,
 checked_at DATETIME NOT NULL
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS orby_scan_findings (
 bucket_end DATETIME NOT NULL,
 direction VARCHAR(3) CHARACTER SET ascii NOT NULL,
 kind VARCHAR(12) CHARACTER SET ascii NOT NULL,
 src_ip VARCHAR(45) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 target_key VARCHAR(45) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 destinations INT UNSIGNED NOT NULL,
 ports INT UNSIGNED NOT NULL,
 records BIGINT UNSIGNED NOT NULL,
 detail JSON NOT NULL,
 PRIMARY KEY(bucket_end,direction,kind,src_ip,target_key),
 INDEX ix_scan_src(src_ip,bucket_end)
) ENGINE=InnoDB;
