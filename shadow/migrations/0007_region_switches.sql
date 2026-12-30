-- Per-operator region switches (core CORE-16.E10). The cloud
-- admin decides, per operator, whether each fiat rail region is
-- on or off. Only decided regions have a row; the stored map is
-- the single source of truth, and a signed config may publish
-- only when its region switches match this map exactly.
-- Region is stored by its shared-core wire name. No credential
-- or secret value is stored here.
CREATE TABLE operator_region_switches (
  operator_id TEXT NOT NULL REFERENCES operators(id),
  region TEXT NOT NULL,
  enabled INTEGER NOT NULL,
  updated_by TEXT NOT NULL,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (operator_id, region)
);
