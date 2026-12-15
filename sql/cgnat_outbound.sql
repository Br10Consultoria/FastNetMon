CREATE TABLE IF NOT EXISTS orby_cgnat_outbound_windows (
 bucket_end DATETIME NOT NULL, if_index BIGINT UNSIGNED NOT NULL,
 state VARCHAR(24) NOT NULL, signals INT UNSIGNED NOT NULL,
 detail MEDIUMTEXT NOT NULL, checked_at DATETIME NOT NULL,
 PRIMARY KEY(bucket_end,if_index)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Compact public-facing signal index; no source ports or private NAT mappings.
CREATE TABLE IF NOT EXISTS orby_cgnat_signal_summary (
 bucket_end DATETIME NOT NULL, if_index BIGINT UNSIGNED NOT NULL,
 src_ip VARCHAR(45) NOT NULL, protocol VARCHAR(20) NOT NULL,
 severity VARCHAR(12) NOT NULL, category VARCHAR(80) NOT NULL,
 peak_mbps DOUBLE NOT NULL, peak_pps DOUBLE NOT NULL,
 signals VARCHAR(512) NOT NULL,
 PRIMARY KEY(bucket_end,if_index,src_ip,protocol),
 KEY source_time(src_ip,bucket_end)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Expose only status fields (no raw JSON) to the dashboard.
CREATE OR REPLACE SQL SECURITY DEFINER VIEW orby_cgnat_window_status AS
SELECT bucket_end,if_index,state,signals,checked_at
FROM orby_cgnat_outbound_windows;

-- Restricted per-private-IP NETMAP analysis, not granted to Grafana.
CREATE DATABASE IF NOT EXISTS orbymon_private CHARACTER SET utf8mb4;
CREATE TABLE IF NOT EXISTS orbymon_private.orby_cgnat_private_windows (
 bucket_end DATETIME NOT NULL, if_index BIGINT UNSIGNED NOT NULL,
 detail MEDIUMTEXT NOT NULL,
 PRIMARY KEY(bucket_end,if_index)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS orbymon_private.orby_netmap_versions (
 id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
 effective_utc DATETIME(6) NOT NULL,
 created_by VARCHAR(80) NOT NULL,
 rule_count INT UNSIGNED NOT NULL,
 body MEDIUMTEXT NOT NULL,
 PRIMARY KEY(id), UNIQUE KEY effective_time(effective_utc)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
