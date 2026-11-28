-- Licenses a component's SBOMs declare, one CycloneDX license per entry
-- (SPDX id, else name, else the whole expression). Empty means unknown.
ALTER TABLE components ADD COLUMN licenses TEXT[] NOT NULL DEFAULT '{}';
