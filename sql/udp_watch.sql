CREATE TABLE IF NOT EXISTS orby_udp_windows (
 bucket_end DATETIME NOT NULL PRIMARY KEY,
 observed_in INT UNSIGNED NOT NULL,
 observed_out INT UNSIGNED NOT NULL,
 signals INT UNSIGNED NOT NULL,
 checked_at DATETIME NOT NULL
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS orby_udp_findings (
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
 INDEX ix_udp_src(src_ip,bucket_end)
) ENGINE=InnoDB;
