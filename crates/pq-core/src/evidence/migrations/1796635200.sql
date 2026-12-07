-- Refresh policy for pq-map's certwatch chain query (kind `ct-chain`).
-- The chain walk is part of the same certwatch DB read path as `ct-db`,
-- so it follows the identical rule: results are cached indefinitely
-- (the query filters to currently-valid certificates). Keep this row
-- in step with `ct-db` — it is the same rule, not a separate one.
INSERT OR IGNORE INTO refresh_policies (kind, name, fresh_for_secs, allow_stale, stale_for_secs, ttl_min_secs, ttl_max_secs) VALUES
    ('ct-chain', 'default', NULL, 0, NULL, NULL, NULL)
;
