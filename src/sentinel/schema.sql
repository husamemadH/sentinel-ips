CREATE TABLE identity(profile TEXT PRIMARY KEY);
CREATE TABLE runs(
 id TEXT PRIMARY KEY, profile TEXT NOT NULL, start_utc_ms INTEGER NOT NULL,
 end_utc_ms INTEGER, config_hash TEXT NOT NULL, end_reason TEXT
);
CREATE TABLE decisions(
 id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT NOT NULL REFERENCES runs ON DELETE CASCADE,
 elapsed_ms INTEGER NOT NULL, src TEXT NOT NULL, reasons_json TEXT NOT NULL, reason TEXT NOT NULL,
 before_score INTEGER NOT NULL, after_score INTEGER NOT NULL, threshold INTEGER NOT NULL,
 revision INTEGER NOT NULL, requested_action TEXT NOT NULL, result TEXT NOT NULL, request_id TEXT UNIQUE,
 expires_utc_ms INTEGER, note TEXT NOT NULL
);
CREATE TABLE findings(
 id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT NOT NULL REFERENCES runs ON DELETE CASCADE,
 elapsed_ms INTEGER NOT NULL, src TEXT, rule TEXT NOT NULL, severity TEXT NOT NULL,
 observed_count INTEGER, window_ms INTEGER, evidence_json TEXT NOT NULL, revision INTEGER NOT NULL,
 decision_id INTEGER REFERENCES decisions ON DELETE CASCADE, score INTEGER NOT NULL, status TEXT NOT NULL,
 reason TEXT NOT NULL, original_ms INTEGER
);
CREATE TABLE score_changes(
 id INTEGER PRIMARY KEY, run_id TEXT NOT NULL REFERENCES runs ON DELETE CASCADE, elapsed_ms INTEGER NOT NULL,
 src TEXT NOT NULL, reason TEXT NOT NULL, delta INTEGER NOT NULL, before INTEGER NOT NULL, after INTEGER NOT NULL,
 decision_id INTEGER REFERENCES decisions ON DELETE CASCADE
);
CREATE TABLE actions(
 id INTEGER PRIMARY KEY, decision_id INTEGER NOT NULL REFERENCES decisions ON DELETE CASCADE,
 elapsed_ms INTEGER NOT NULL, status TEXT NOT NULL, reason_code TEXT NOT NULL,
 verified_utc_ms INTEGER, expires_utc_ms INTEGER
);
CREATE TABLE blacklist(
 ip TEXT PRIMARY KEY, reason TEXT NOT NULL, created_utc_ms INTEGER NOT NULL, desired INTEGER NOT NULL,
 revision INTEGER NOT NULL, sync_status TEXT NOT NULL
);
CREATE TABLE settings(
 revision INTEGER PRIMARY KEY, effective_json TEXT NOT NULL, hash TEXT NOT NULL, changed_utc_ms INTEGER NOT NULL
);
CREATE TABLE services(
 run_id TEXT NOT NULL REFERENCES runs ON DELETE CASCADE, binding_key TEXT NOT NULL,
 first_ms INTEGER NOT NULL, last_ms INTEGER NOT NULL, status TEXT NOT NULL, warning INTEGER NOT NULL,
 process TEXT, PRIMARY KEY(run_id,binding_key)
);
CREATE TABLE metrics(
 run_id TEXT NOT NULL REFERENCES runs ON DELETE CASCADE, second INTEGER NOT NULL, packets INTEGER NOT NULL,
 wire_bytes INTEGER NOT NULL, findings INTEGER NOT NULL, queue_losses INTEGER NOT NULL,
 simulated_drops INTEGER NOT NULL, kernel_drops INTEGER, coverage TEXT NOT NULL, PRIMARY KEY(run_id,second)
);
CREATE TABLE audit(
 id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT NOT NULL REFERENCES runs ON DELETE CASCADE, elapsed_ms INTEGER NOT NULL,
 actor TEXT NOT NULL, operation TEXT NOT NULL, target TEXT, request_id TEXT, sanitized_result TEXT NOT NULL
);
CREATE TABLE commands(
 request_id TEXT PRIMARY KEY, run_id TEXT NOT NULL REFERENCES runs ON DELETE CASCADE,
 request_hash TEXT NOT NULL, response_json TEXT NOT NULL, status INTEGER NOT NULL
);
CREATE INDEX f_decision ON findings(decision_id);
CREATE INDEX f_time ON findings(run_id,id);
CREATE INDEX f_src ON findings(run_id,src,id);
CREATE INDEX f_rule ON findings(run_id,rule,id);
CREATE INDEX d_src ON decisions(run_id,src,id);
CREATE INDEX d_result ON decisions(result);
CREATE INDEX a_run ON audit(run_id,id);
CREATE INDEX actions_decision ON actions(decision_id);
CREATE INDEX changes_decision ON score_changes(decision_id);
CREATE INDEX changes_run ON score_changes(run_id);
CREATE INDEX commands_run ON commands(run_id);

