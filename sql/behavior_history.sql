CREATE TABLE IF NOT EXISTS orby_behavior_snapshots (
 bucket_end DATETIME NOT NULL PRIMARY KEY,
 policy_hash CHAR(64) CHARACTER SET ascii NOT NULL,
 tcp_min SMALLINT UNSIGNED NOT NULL,
 udp_min SMALLINT UNSIGNED NOT NULL,
 row_count INT UNSIGNED NOT NULL,
 chunk_count INT UNSIGNED NOT NULL
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS orby_behavior_chunks (
 bucket_end DATETIME NOT NULL,
 chunk_no INT UNSIGNED NOT NULL,
 payload JSON NOT NULL,
 PRIMARY KEY(bucket_end,chunk_no)
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS orby_behavior_long_windows (
 bucket_end DATETIME NOT NULL,
 horizon TINYINT UNSIGNED NOT NULL,
 state VARCHAR(12) CHARACTER SET ascii NOT NULL,
 available TINYINT UNSIGNED NOT NULL,
 observed INT UNSIGNED NOT NULL,
 signals INT UNSIGNED NOT NULL,
 reason VARCHAR(240) NOT NULL,
 checked_at DATETIME NOT NULL,
 PRIMARY KEY(bucket_end,horizon)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
CREATE TABLE IF NOT EXISTS orby_behavior_long_findings (
 bucket_end DATETIME NOT NULL,
 horizon TINYINT UNSIGNED NOT NULL,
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
 PRIMARY KEY(bucket_end,horizon,protocol,direction,kind,network,ip,port),
 INDEX ix_long_ip(ip,bucket_end)
) ENGINE=InnoDB;
