package store

// migrations are applied in order. Never edit a released one; append instead.
var migrations = []string{schemaV1, `
ALTER TABLE discoveries ADD COLUMN cross_host INTEGER NOT NULL DEFAULT 0;
ALTER TABLE tasks ADD COLUMN urls TEXT NOT NULL DEFAULT '[]';
`, `
ALTER TABLE observations ADD COLUMN content INTEGER NOT NULL DEFAULT 0;
CREATE TABLE content_matches (
  job INTEGER NOT NULL REFERENCES jobs(seq), url_id INTEGER NOT NULL REFERENCES urls(id),
  rule TEXT NOT NULL, evidence TEXT NOT NULL, line INTEGER NOT NULL, count INTEGER NOT NULL,
  PRIMARY KEY (job, url_id, rule, evidence)
) STRICT, WITHOUT ROWID;
`, `
ALTER TABLE jobs ADD COLUMN output TEXT NOT NULL DEFAULT '{}';
`, `
ALTER TABLE observations ADD COLUMN size INTEGER NOT NULL DEFAULT 0;
ALTER TABLE observations ADD COLUMN hash TEXT NOT NULL DEFAULT '';
ALTER TABLE observations ADD COLUMN title TEXT NOT NULL DEFAULT '';
ALTER TABLE content_matches ADD COLUMN file TEXT NOT NULL DEFAULT '';
ALTER TABLE tasks ADD COLUMN purpose TEXT NOT NULL DEFAULT '';
CREATE TABLE routes (
  job INTEGER NOT NULL REFERENCES jobs(seq), url_id INTEGER NOT NULL REFERENCES urls(id),
  source TEXT NOT NULL, method TEXT NOT NULL, target TEXT NOT NULL, host TEXT NOT NULL,
  params TEXT NOT NULL, file TEXT NOT NULL, line INTEGER NOT NULL,
  PRIMARY KEY (job, url_id, source, method, target)
) STRICT, WITHOUT ROWID;
`, `
CREATE TABLE surface (
  job INTEGER NOT NULL REFERENCES jobs(seq), host TEXT NOT NULL,
  address TEXT NOT NULL, port INTEGER NOT NULL, source TEXT NOT NULL,
  detail TEXT NOT NULL, in_scope INTEGER NOT NULL, reason TEXT NOT NULL,
  PRIMARY KEY (job, host, address, port, source)
) STRICT, WITHOUT ROWID;
`}

const schemaV1 = `
CREATE TABLE programs (
  id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE,
  scope_revision INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL
) STRICT;
CREATE TABLE scope_revisions (
  program_id INTEGER NOT NULL REFERENCES programs(id), revision INTEGER NOT NULL,
  created_at INTEGER NOT NULL, PRIMARY KEY (program_id, revision)
) STRICT, WITHOUT ROWID;
CREATE TABLE scope_rules (
  program_id INTEGER NOT NULL, revision INTEGER NOT NULL,
  pattern TEXT NOT NULL, exclude INTEGER NOT NULL,
  PRIMARY KEY (program_id, revision, exclude, pattern),
  FOREIGN KEY (program_id, revision) REFERENCES scope_revisions(program_id, revision)
) STRICT, WITHOUT ROWID;
CREATE TABLE assets (
  program_id INTEGER NOT NULL REFERENCES programs(id), host TEXT NOT NULL,
  registered_domain TEXT NOT NULL, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL,
  PRIMARY KEY (program_id, host)
) STRICT, WITHOUT ROWID;
CREATE TABLE jobs (
  seq INTEGER PRIMARY KEY, id TEXT NOT NULL UNIQUE,
  program_id INTEGER NOT NULL REFERENCES programs(id), scope_revision INTEGER NOT NULL,
  state TEXT NOT NULL, profile TEXT NOT NULL, settings TEXT NOT NULL,
  created_at INTEGER NOT NULL, started_at INTEGER, finished_at INTEGER,
  owner TEXT, lease_until INTEGER, cancel_requested INTEGER NOT NULL DEFAULT 0,
  error TEXT NOT NULL DEFAULT ''
) STRICT;
CREATE TABLE targets (
  id INTEGER PRIMARY KEY, job INTEGER NOT NULL REFERENCES jobs(seq),
  original TEXT NOT NULL, kind TEXT NOT NULL, value TEXT NOT NULL, host TEXT NOT NULL,
  accepted INTEGER NOT NULL, reason TEXT NOT NULL,
  UNIQUE (job, value, original)
) STRICT;
CREATE INDEX targets_host ON targets(job, host);
CREATE TABLE tasks (
  id INTEGER PRIMARY KEY, job INTEGER NOT NULL REFERENCES jobs(seq),
  tool TEXT NOT NULL, seed TEXT NOT NULL, state TEXT NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0, not_before INTEGER NOT NULL DEFAULT 0,
  started_at INTEGER, finished_at INTEGER,
  stats TEXT NOT NULL DEFAULT '{}', error TEXT NOT NULL DEFAULT '',
  UNIQUE (job, tool, seed)
) STRICT;
CREATE INDEX tasks_due ON tasks(job, state, not_before);
CREATE TABLE urls (
  id INTEGER PRIMARY KEY, program_id INTEGER NOT NULL REFERENCES programs(id),
  normalized TEXT NOT NULL,
  endpoint TEXT GENERATED ALWAYS AS (CASE instr(normalized,'?') WHEN 0 THEN normalized ELSE substr(normalized,1,instr(normalized,'?')-1) END) VIRTUAL,
  host TEXT NOT NULL, registered_domain TEXT NOT NULL,
  first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL,
  UNIQUE (program_id, normalized)
) STRICT;
CREATE TABLE discoveries (
  job INTEGER NOT NULL REFERENCES jobs(seq), url_id INTEGER NOT NULL REFERENCES urls(id),
  tool TEXT NOT NULL, source TEXT NOT NULL, original TEXT NOT NULL,
  parent TEXT NOT NULL, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL,
  PRIMARY KEY (job, url_id, tool, source, original)
) STRICT, WITHOUT ROWID;
CREATE TABLE observations (
  job INTEGER NOT NULL REFERENCES jobs(seq), url_id INTEGER NOT NULL REFERENCES urls(id),
  method TEXT NOT NULL, status INTEGER NOT NULL, content_type TEXT NOT NULL,
  PRIMARY KEY (job, url_id, method, status)
) STRICT, WITHOUT ROWID;
CREATE TABLE out_of_scope (
  job INTEGER NOT NULL REFERENCES jobs(seq), url TEXT NOT NULL, tool TEXT NOT NULL,
  reason TEXT NOT NULL, PRIMARY KEY (job, url, tool)
) STRICT, WITHOUT ROWID;
CREATE TABLE audit (
  id INTEGER PRIMARY KEY, at INTEGER NOT NULL, job TEXT NOT NULL,
  event TEXT NOT NULL, detail TEXT NOT NULL
) STRICT;
`
