// Review record schema. See docs/DESIGN.md §4.4.
export const SCHEMA_VERSION = 17;

/** Relations between nodes. v4 added contradicts and confirms (a fact about another record, docs/DESIGN.md §27). */
export const EDGE_RELS = ["serves", "derived_from", "yields", "proves", "duplicates", "contradicts", "confirms"] as const;

export const EDGES_SQL = `
CREATE TABLE IF NOT EXISTS edges (
  run_id INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
  src    INTEGER NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
  dst    INTEGER NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
  rel    TEXT NOT NULL CHECK (rel IN (${EDGE_RELS.map((r) => `'${r}'`).join(",")})),
  PRIMARY KEY (src, rel, dst),
  CHECK (src <> dst)
);
CREATE INDEX IF NOT EXISTS idx_edges_dst ON edges(dst, rel);
`;

/**
 * What must outlive a planner round (schema v11): the user's directions (hint) and the planner's own
 * notes (note). Same definition as opencode-security's v11.
 */
export const NOTES_SQL = `
CREATE TABLE IF NOT EXISTS run_notes (
  id         INTEGER PRIMARY KEY,
  run_id     INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
  kind       TEXT NOT NULL CHECK (kind IN ('hint','note')),
  author     TEXT NOT NULL,               -- user | planner
  text       TEXT NOT NULL,
  state      TEXT NOT NULL DEFAULT 'active' CHECK (state IN ('active','retired')),
  created_at TEXT NOT NULL,
  round      INTEGER                      -- the planner round it was made in (a hint: the latest round then)
);
CREATE INDEX IF NOT EXISTS idx_notes_run ON run_notes(run_id, state);
`;

/**
 * Questions only the user can answer. v12 added the kind 'login': the planner asks for a login window
 * and pi-security opens it (docs/DESIGN.md §26.7); the CHECK of an older table does not accept it.
 */
export const REQUEST_KINDS = ["questions", "policy", "decision", "login"] as const;

export const REQUESTS_SQL = `
-- Questions only the user can answer: scope confirmation, policy approval, decisions the planner asks for,
-- and logins only the user can complete.
-- body is what was shown; digest is its hash; via says where the answer came from.
CREATE TABLE IF NOT EXISTS user_requests (
  id          INTEGER PRIMARY KEY,
  run_id      INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
  kind        TEXT NOT NULL CHECK (kind IN (${REQUEST_KINDS.map((k) => `'${k}'`).join(",")})),
  asked_by    TEXT NOT NULL,              -- front | planner | system
  title       TEXT NOT NULL,
  body        TEXT NOT NULL,
  payload     TEXT NOT NULL DEFAULT '{}',
  digest      TEXT NOT NULL,
  state       TEXT NOT NULL DEFAULT 'pending' CHECK (state IN ('pending','answered','cancelled')),
  answer      TEXT,
  via         TEXT,                       -- dialog
  created_at  TEXT NOT NULL,
  answered_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_requests_run ON user_requests(run_id, state);
`;

/** v13: questions open in a session right now, for the web UI to show and answer (src/core/asks.ts). */
export const ASKS_SQL = `
CREATE TABLE IF NOT EXISTS open_asks (
  id          INTEGER PRIMARY KEY,
  run_id      INTEGER REFERENCES runs(id) ON DELETE CASCADE,
  view        TEXT NOT NULL,              -- JSON: what the page shows (AskView)
  state       TEXT NOT NULL DEFAULT 'pending' CHECK (state IN ('pending','answered','closed')),
  answer      TEXT,                       -- JSON: choice, label, feedback
  via         TEXT,                       -- pi | web
  pid         INTEGER NOT NULL,           -- the asking pi process; its questions end with it
  created_at  TEXT NOT NULL,
  answered_at TEXT
);
`;

/**
 * v15: settled work folded into digests (src/core/digest.ts): digests, their members, and when records
 * went cold. Derived data: dropping the tables gives back the unfolded round message.
 */
export const DIGESTS_SQL = `
CREATE TABLE IF NOT EXISTS run_digests (
  id            INTEGER PRIMARY KEY,
  run_id        INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
  seq           INTEGER NOT NULL,             -- the number shown: digest #seq of the run
  state         TEXT NOT NULL DEFAULT 'active' CHECK (state IN ('active','superseded')),
  signature     TEXT NOT NULL,                -- members and their versions when it was written
  body          TEXT NOT NULL,
  source        TEXT NOT NULL CHECK (source IN ('model','fallback')),
  anchors       TEXT NOT NULL DEFAULT '[]',   -- parents outside the digest, given as context
  round         INTEGER,
  created_at    TEXT NOT NULL,
  superseded_at TEXT,
  UNIQUE (run_id, seq)
);
CREATE TABLE IF NOT EXISTS digest_members (
  digest_id INTEGER NOT NULL REFERENCES run_digests(id) ON DELETE CASCADE,
  node_id   INTEGER NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
  version   TEXT NOT NULL,                    -- the record's updated_at when it was folded
  active    INTEGER NOT NULL DEFAULT 1,       -- 0: it left the digest (changed or in use again)
  PRIMARY KEY (digest_id, node_id)
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_digest_members_one ON digest_members(node_id) WHERE active = 1;
CREATE TABLE IF NOT EXISTS node_cold (
  node_id    INTEGER PRIMARY KEY REFERENCES nodes(id) ON DELETE CASCADE,
  run_id     INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
  since      INTEGER NOT NULL,                -- the planner round it went cold in
  version    TEXT NOT NULL                    -- its updated_at then: a change makes it cold anew
);
CREATE INDEX IF NOT EXISTS idx_node_cold_run ON node_cold(run_id);
`;

/** v11: the front session is an actor of its own; the CHECK of an older table does not accept it. */
export const ACTIVITY_SQL = `
-- ── activity (schema v5, docs/DESIGN.md §30) ─────────────────
-- Tool calls and messages of the planner's rounds, the workers, and the front session (the user's pi
-- session; 'front' since v11, before that its activity was the planner's). rev grows with every insert and update,
-- so a reader can ask for what changed since the rev it last saw.
CREATE TABLE IF NOT EXISTS run_activity (
  id          INTEGER PRIMARY KEY,
  rev         INTEGER NOT NULL,
  run_id      INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
  intent_id   INTEGER,
  actor       TEXT NOT NULL CHECK (actor IN ('planner','worker','user','front')),
  kind        TEXT NOT NULL CHECK (kind IN ('tool','say')),
  tool        TEXT,
  summary     TEXT NOT NULL,
  detail      TEXT,
  state       TEXT CHECK (state IN ('running','ok','error','aborted')),
  at          TEXT NOT NULL,
  ended_at    TEXT,
  duration_ms INTEGER
);
CREATE INDEX IF NOT EXISTS idx_activity_run_rev ON run_activity(run_id, rev);
CREATE INDEX IF NOT EXISTS idx_activity_run_at ON run_activity(run_id, at);
CREATE INDEX IF NOT EXISTS idx_activity_open ON run_activity(run_id, intent_id) WHERE state = 'running';
`;

export const SCHEMA_SQL = `
-- ── run and plan ───────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS runs (
  id                   INTEGER PRIMARY KEY,
  request              TEXT NOT NULL,
  status               TEXT NOT NULL CHECK (status IN
                         ('scoping','active','needs_attention','completed','aborted')),
  pi_session_id        TEXT,
  created_at           TEXT NOT NULL,
  scope_confirmed_at   TEXT,
  auto_mode   INTEGER NOT NULL DEFAULT 0, -- v14: questions nobody answers are answered automatically (docs/DESIGN.md §36)
  pending_confirmation TEXT,            -- JSON written by the extension when the user confirms in confirm_scope
  ended_at             TEXT,
  end_reason           TEXT,
  report_path          TEXT,
  paused_at            TEXT,            -- set while the run is paused (docs/DESIGN.md §31)
  paused_ms            INTEGER NOT NULL DEFAULT 0, -- time spent paused before, not counted as run time
  pause_due_at         TEXT             -- v17: when the user scheduled the run to pause; NULL without a schedule
);

-- v7: an ended run reopened with /security-review continue (docs/DESIGN.md §32)
CREATE TABLE IF NOT EXISTS run_continuations (
  id               INTEGER PRIMARY KEY,
  run_id           INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
  at               TEXT NOT NULL,
  message          TEXT NOT NULL DEFAULT '',
  previous_status  TEXT NOT NULL,
  previous_ended_at TEXT,
  previous_end_reason TEXT,
  gap_ms           INTEGER NOT NULL DEFAULT 0,   -- time between the end and the reopening, not counted
  confirmed_at     TEXT,                          -- define_run recorded what the instruction adds
  cancelled_at     TEXT,                          -- stopped before that: the run went back as it was
  goal_ids         TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX IF NOT EXISTS idx_continuations_run ON run_continuations(run_id, id);

CREATE TABLE IF NOT EXISTS run_scopes (
  run_id       INTEGER PRIMARY KEY REFERENCES runs(id) ON DELETE CASCADE,
  targets      TEXT NOT NULL,
  modes        TEXT NOT NULL,
  in_scope     TEXT NOT NULL DEFAULT '[]',
  out_of_scope TEXT NOT NULL DEFAULT '[]',
  assumptions  TEXT NOT NULL DEFAULT '[]',
  confirmation TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS plan_steps (
  id         INTEGER PRIMARY KEY,
  run_id     INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
  ord        INTEGER NOT NULL,
  text       TEXT NOT NULL,
  status     TEXT NOT NULL CHECK (status IN ('pending','in_progress','done','dropped')),
  intent_ids TEXT NOT NULL DEFAULT '[]',
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_plan_run ON plan_steps(run_id, ord);

-- ── exploration graph ─────────────────────────────────────────
CREATE TABLE IF NOT EXISTS nodes (
  id         INTEGER PRIMARY KEY,
  run_id     INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
  kind       TEXT NOT NULL CHECK (kind IN ('goal','intent','fact','finding')),
  seq        INTEGER NOT NULL DEFAULT 0,   -- v8: the number shown, from 1 per run and kind (docs/DESIGN.md §33)
  state      TEXT NOT NULL,
  title      TEXT NOT NULL,
  body       TEXT NOT NULL DEFAULT '{}',
  author     TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  CHECK (
    (kind = 'goal'    AND state IN ('open','met','abandoned')) OR
    (kind = 'intent'  AND state IN ('open','queued','running','done','blocked',
                                    'exhausted','failed','cancelled')) OR
    (kind = 'fact'    AND state IN ('recorded','dismissed')) OR
    (kind = 'finding' AND state IN ('reported','duplicate','dismissed'))
  )
);
CREATE INDEX IF NOT EXISTS idx_nodes_run_kind ON nodes(run_id, kind, state);

${EDGES_SQL}

CREATE TABLE IF NOT EXISTS finding_attrs (
  node_id             INTEGER PRIMARY KEY REFERENCES nodes(id) ON DELETE CASCADE,
  severity            TEXT NOT NULL CHECK (severity IN ('critical','high','medium','low','info')),
  category            TEXT NOT NULL,
  cwe                 TEXT,
  verification_status TEXT NOT NULL CHECK (verification_status IN ('confirmed','likely')),
  verification_method TEXT NOT NULL CHECK (verification_method IN
                        ('source_review','behavioral_observation','configuration_review'))
);

-- ── component graph (shared across runs) ──────────────────────
CREATE TABLE IF NOT EXISTS components (
  id           INTEGER PRIMARY KEY,
  category     TEXT NOT NULL CHECK (category IN ('web','code','mobile','binary')),
  kind         TEXT NOT NULL,
  natural_key  TEXT NOT NULL UNIQUE,
  name         TEXT NOT NULL,
  parent_id    INTEGER REFERENCES components(id),
  attrs        TEXT NOT NULL DEFAULT '{}',
  first_run_id INTEGER REFERENCES runs(id),
  last_run_id  INTEGER REFERENCES runs(id),
  created_at   TEXT NOT NULL,
  updated_at   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_components_kind ON components(kind);
CREATE INDEX IF NOT EXISTS idx_components_parent ON components(parent_id);

CREATE TABLE IF NOT EXISTS component_edges (
  src          INTEGER NOT NULL REFERENCES components(id) ON DELETE CASCADE,
  dst          INTEGER NOT NULL REFERENCES components(id) ON DELETE CASCADE,
  rel          TEXT NOT NULL CHECK (rel IN
                 ('implemented_by','calls','depends_on','built_from','exposes')),
  first_run_id INTEGER REFERENCES runs(id),
  PRIMARY KEY (src, rel, dst),
  CHECK (src <> dst)
);

CREATE TABLE IF NOT EXISTS node_components (
  node_id      INTEGER NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
  component_id INTEGER NOT NULL REFERENCES components(id) ON DELETE CASCADE,
  role         TEXT NOT NULL CHECK (role IN ('target','observed','affected')),
  PRIMARY KEY (node_id, component_id, role)
);
CREATE INDEX IF NOT EXISTS idx_node_components_comp ON node_components(component_id);

CREATE TABLE IF NOT EXISTS run_components (
  run_id       INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
  component_id INTEGER NOT NULL REFERENCES components(id) ON DELETE CASCADE,
  PRIMARY KEY (run_id, component_id)
);

-- ── event log ─────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS run_events (
  id      INTEGER PRIMARY KEY,
  run_id  INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
  at      TEXT NOT NULL,
  kind    TEXT NOT NULL,
  node_id INTEGER,
  actor   TEXT NOT NULL,
  summary TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_run ON run_events(run_id, id);

-- ── rules of engagement (schema v2) ───────────────────────────
-- Approved policy versions. A new version is written only after the user approves it in the
-- dialog pi-security shows; the newest version is the one enforced.
CREATE TABLE IF NOT EXISTS run_policies (
  run_id      INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
  version     INTEGER NOT NULL,
  policy      TEXT NOT NULL,            -- JSON {rules, advisories}
  reason      TEXT NOT NULL,
  approval    TEXT NOT NULL,            -- JSON {method, at, digest}
  approved_at TEXT NOT NULL,
  PRIMARY KEY (run_id, version)
);

-- Whether bash commands of this run run in the sandbox, and why not when they do not.
CREATE TABLE IF NOT EXISTS run_enforcement (
  run_id     INTEGER PRIMARY KEY REFERENCES runs(id) ON DELETE CASCADE,
  sandbox    TEXT NOT NULL CHECK (sandbox IN ('enforced','disabled')),
  reason     TEXT,
  decided_at TEXT NOT NULL,
  upstream   TEXT                       -- upstream proxy in use, credentials removed
);

-- Accesses refused by the policy (and sandbox failures), one row per distinct target and actor.
CREATE TABLE IF NOT EXISTS policy_blocks (
  id             INTEGER PRIMARY KEY,
  run_id         INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
  intent_id      INTEGER NOT NULL DEFAULT 0,   -- 0 for the planner (NULL would defeat the UNIQUE key)
  actor          TEXT NOT NULL,         -- planner | worker
  action         TEXT NOT NULL,         -- net.connect | sandbox
  target         TEXT NOT NULL,
  rule_id        TEXT,                  -- NULL when the default decided
  policy_version INTEGER,
  reason         TEXT NOT NULL,
  first_at       TEXT NOT NULL,
  last_at        TEXT NOT NULL,
  count          INTEGER NOT NULL DEFAULT 1,
  UNIQUE (run_id, intent_id, actor, action, target)
);
CREATE INDEX IF NOT EXISTS idx_policy_blocks_run ON policy_blocks(run_id, id);

-- ── model usage (schema v3) ────────────────────────────────────
-- Tokens and cost per run. source is 'planner' (summed per reply) or 'worker:<session file>'
-- (replaced with the session's total each time the worker ends, so resumes are not counted twice).
-- model (schema v9) is "provider/model id" of the source's latest reply; NULL in earlier records.
CREATE TABLE IF NOT EXISTS run_usage (
  run_id      INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
  source      TEXT NOT NULL,
  intent_id   INTEGER,
  input       INTEGER NOT NULL DEFAULT 0,
  output      INTEGER NOT NULL DEFAULT 0,
  cache_read  INTEGER NOT NULL DEFAULT 0,
  cache_write INTEGER NOT NULL DEFAULT 0,
  cost        REAL NOT NULL DEFAULT 0,
  turns       INTEGER NOT NULL DEFAULT 0,
  updated_at  TEXT NOT NULL,
  model       TEXT,
  PRIMARY KEY (run_id, source)
);

-- v16: the run's totals over time, one row per half minute in which they changed (src/core/runs.ts).
-- The web UI draws the cost and the tokens over the run from them; runs from before have none.
CREATE TABLE IF NOT EXISTS run_usage_samples (
  run_id      INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
  bucket      INTEGER NOT NULL,
  at          TEXT NOT NULL,
  cost        REAL NOT NULL,
  input       INTEGER NOT NULL,
  output      INTEGER NOT NULL,
  cache_read  INTEGER NOT NULL,
  cache_write INTEGER NOT NULL,
  PRIMARY KEY (run_id, bucket)
);

${ACTIVITY_SQL}
-- ── stateless planner (schema v11) ────────────────────────────
-- One row per planner round: a fresh agent run that reads the record, decides, and ends.
-- session_id: the round's pi-subagents run id, when it has one.
CREATE TABLE IF NOT EXISTS planner_rounds (
  id         INTEGER PRIMARY KEY,
  run_id     INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
  round      INTEGER NOT NULL,
  session_id TEXT,
  triggers   TEXT NOT NULL DEFAULT '{}',
  outcome    TEXT,                        -- ended | failed | interrupted | stalled
  started_at TEXT NOT NULL,
  ended_at   TEXT,
  UNIQUE (run_id, round)
);

${NOTES_SQL}

${REQUESTS_SQL}
${ASKS_SQL}
${DIGESTS_SQL}
-- ── search ────────────────────────────────────────────────────
CREATE VIRTUAL TABLE IF NOT EXISTS node_fts USING fts5(
  title, body, content='nodes', content_rowid='id', tokenize='trigram'
);
CREATE TRIGGER IF NOT EXISTS nodes_fts_ai AFTER INSERT ON nodes BEGIN
  INSERT INTO node_fts(rowid, title, body) VALUES (new.id, new.title, new.body);
END;
CREATE TRIGGER IF NOT EXISTS nodes_fts_ad AFTER DELETE ON nodes BEGIN
  INSERT INTO node_fts(node_fts, rowid, title, body) VALUES ('delete', old.id, old.title, old.body);
END;
CREATE TRIGGER IF NOT EXISTS nodes_fts_au AFTER UPDATE OF title, body ON nodes BEGIN
  INSERT INTO node_fts(node_fts, rowid, title, body) VALUES ('delete', old.id, old.title, old.body);
  INSERT INTO node_fts(rowid, title, body) VALUES (new.id, new.title, new.body);
END;
`;
