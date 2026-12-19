-- The collection's target as plain data: the domain, resource, or endpoint
-- the collection points at, stored as a queryable column. Previously it was
-- recoverable only by JSON-deserializing `params`, whose key differs per
-- kind (`domain`, `subject`, `name`, `host`, `url`, `target`, `resource`).
-- The write path takes the value from the request's `target()`; this
-- backfill covers stores written before the migration. The ADD COLUMN
-- itself runs as the guarded code step paired with this file in schema.rs
-- (SQLite cannot ADD COLUMN IF NOT EXISTS, and stores whose ledger predates
-- the epoch renaming already have the column); this file holds the index
-- and the backfill, both idempotent.
CREATE INDEX IF NOT EXISTS idx_collections_kind_target
    ON collections(kind, target);

UPDATE collections
   SET target = COALESCE(
       json_extract(params, '$.domain'),
       json_extract(params, '$.subject'),
       json_extract(params, '$.name'),
       json_extract(params, '$.host'),
       json_extract(params, '$.url'),
       json_extract(params, '$.target'),
       json_extract(params, '$.resource')
   )
 WHERE target IS NULL;
