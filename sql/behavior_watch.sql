CREATE TABLE IF NOT EXISTS orby_behavior_windows (
 bucket_end DATETIME NOT NULL PRIMARY KEY,
 observed BIGINT UNSIGNED NOT NULL,
 signals INT UNSIGNED NOT NULL,
 checked_at DATETIME NOT NULL
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS orby_behavior_findings (
 bucket_end DATETIME NOT NULL,
 protocol VARCHAR(3) CHARACTER SET ascii NOT NULL,
 direction VARCHAR(3) CHARACTER SET ascii NOT NULL,
 kind VARCHAR(12) CHARACTER SET ascii NOT NULL,
 network VARCHAR(160) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
 ip VARCHAR(45) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 port SMALLINT UNSIGNED NOT NULL,
 peers INT UNSIGNED NOT NULL,
 slices INT UNSIGNED NOT NULL,
 records BIGINT UNSIGNED NOT NULL,
 detail JSON NOT NULL,
 PRIMARY KEY(bucket_end,protocol,direction,kind,network,ip,port),
 INDEX ix_behavior_ip(ip,bucket_end)
) ENGINE=InnoDB;
