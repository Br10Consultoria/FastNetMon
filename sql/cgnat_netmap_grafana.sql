-- MariaDB >= 10.6 (JSON_TABLE). Create as DBA; grant only the named views.
-- Never grant Grafana access to the underlying private history or NETMAP versions.
CREATE OR REPLACE SQL SECURITY DEFINER VIEW orbymon.orby_netmap_window_metrics AS
SELECT bucket_end,if_index,
 JSON_UNQUOTE(JSON_EXTRACT(detail,'$.state')) AS state,
 CAST(JSON_UNQUOTE(JSON_EXTRACT(detail,'$.eligible_records')) AS UNSIGNED) AS eligible_records,
 CAST(JSON_UNQUOTE(JSON_EXTRACT(detail,'$.mapped_records')) AS UNSIGNED) AS mapped_records,
 CAST(JSON_UNQUOTE(JSON_EXTRACT(detail,'$.signals')) AS UNSIGNED) AS signals,
 JSON_UNQUOTE(JSON_EXTRACT(detail,'$.valid_until')) AS validity,
 JSON_UNQUOTE(JSON_EXTRACT(detail,'$.limited')) AS rank_limited,
 JSON_EXTRACT(detail,'$.mapping_states') AS mapping_states
FROM orbymon_private.orby_cgnat_private_windows;

-- Only the bounded, signaled ranks, with no translated source ports or rule data.
CREATE OR REPLACE SQL SECURITY DEFINER VIEW orbymon_private.orby_netmap_grafana_rank AS
SELECT w.bucket_end,w.if_index,j.private_ip,j.protocol,j.classification,j.severity,
 j.mean_mbps,j.peak_mbps,j.peak_pps,j.bytes_per_packet,j.destinations,j.ports,
 j.history_windows,j.history_peak_mbps,j.horizontal_count,j.horizontal_port,j.vertical_count,j.vertical_dst,
 j.syn_pps,j.ack_pps,j.rst_pps,
 JSON_UNQUOTE(JSON_EXTRACT(w.detail,CONCAT('$.rank[',j.ord-1,'].public_ips'))) AS public_ips,
 JSON_UNQUOTE(JSON_EXTRACT(w.detail,CONCAT('$.rank[',j.ord-1,'].signals'))) AS signals
FROM orbymon_private.orby_cgnat_private_windows w
JOIN JSON_TABLE(w.detail,'$.rank[*]' COLUMNS(
 ord FOR ORDINALITY,
 private_ip VARCHAR(45) PATH '$.src',
 protocol VARCHAR(16) PATH '$.protocol',
 classification VARCHAR(40) PATH '$.classification',
 severity VARCHAR(12) PATH '$.severity',
 mean_mbps DOUBLE PATH '$.mbps',
 peak_mbps DOUBLE PATH '$.peak.mbps',
 peak_pps DOUBLE PATH '$.peak_pps.pps',
 bytes_per_packet DOUBLE PATH '$.bytes_per_packet',
 destinations INT PATH '$.destinations',
 ports INT PATH '$.ports',
 history_windows INT PATH '$.history.observed_windows',
 history_peak_mbps DOUBLE PATH '$.history.median_peak_mbps',
 horizontal_count INT PATH '$.horizontal.count',
 horizontal_port INT PATH '$.horizontal.port',
 vertical_count INT PATH '$.vertical.count',
 vertical_dst VARCHAR(45) PATH '$.vertical.dst',
 syn_pps DOUBLE PATH '$.tcp_flag_evidence.S.pps',
 ack_pps DOUBLE PATH '$.tcp_flag_evidence.A.pps',
 rst_pps DOUBLE PATH '$.tcp_flag_evidence.R.pps'
)) AS j ON TRUE
WHERE JSON_UNQUOTE(JSON_EXTRACT(w.detail,'$.state'))='observed'
 AND j.severity IN ('high','review');

CREATE OR REPLACE SQL SECURITY DEFINER VIEW orbymon_private.orby_netmap_grafana_destinations AS
SELECT w.bucket_end,w.if_index,j.private_ip,j.protocol,j.classification,j.severity,
 j.destination,j.destination_port,j.mean_mbps,j.pps,j.asn,j.asn_name,j.reputation_context
FROM orbymon_private.orby_cgnat_private_windows w
JOIN JSON_TABLE(w.detail,'$.rank[*]' COLUMNS(
 private_ip VARCHAR(45) PATH '$.src',
 protocol VARCHAR(16) PATH '$.protocol',
 classification VARCHAR(40) PATH '$.classification',
 severity VARCHAR(12) PATH '$.severity',
 NESTED PATH '$.evidence[*]' COLUMNS(
  destination VARCHAR(45) PATH '$.dst',
  destination_port INT PATH '$.port',
  mean_mbps DOUBLE PATH '$.mbps',
  pps DOUBLE PATH '$.pps',
  asn BIGINT PATH '$.asn',
  asn_name VARCHAR(255) PATH '$.asn_name',
  reputation_context VARCHAR(255) PATH '$.reputation_context'
 )
)) AS j ON TRUE
WHERE JSON_UNQUOTE(JSON_EXTRACT(w.detail,'$.state'))='observed'
 AND j.severity IN ('high','review') AND j.destination IS NOT NULL;

CREATE OR REPLACE SQL SECURITY DEFINER VIEW orbymon_private.orby_netmap_grafana_groups AS
SELECT w.bucket_end,w.if_index,j.event_minute,j.protocol,j.destination,j.destination_port,
 j.origin_count,j.mbps,j.pps,j.common_targets,
 JSON_UNQUOTE(JSON_EXTRACT(w.detail,CONCAT('$.distributed[',j.ord-1,'].origins'))) AS private_origins
FROM orbymon_private.orby_cgnat_private_windows w
JOIN JSON_TABLE(w.detail,'$.distributed[*]' COLUMNS(
 ord FOR ORDINALITY,
 event_minute VARCHAR(32) PATH '$.at',
 protocol VARCHAR(16) PATH '$.protocol',
 destination VARCHAR(45) PATH '$.dst',
 destination_port INT PATH '$.port',
 origin_count INT PATH '$.origin_count',
 mbps DOUBLE PATH '$.mbps',
 pps DOUBLE PATH '$.pps',
 common_targets INT PATH '$.common_targets'
)) AS j ON TRUE
WHERE JSON_UNQUOTE(JSON_EXTRACT(w.detail,'$.state'))='observed';
