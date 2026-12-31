PRAGMA foreign_keys = ON;

CREATE TABLE detection_batch (
    id              INTEGER PRIMARY KEY,
    status          TEXT    NOT NULL CHECK (status IN ('queued', 'running', 'succeeded', 'failed')),
    total_rows      INTEGER NOT NULL CHECK (total_rows >= 0),
    accepted_rows   INTEGER NOT NULL CHECK (accepted_rows >= 0 AND accepted_rows <= total_rows),
    processed_rows  INTEGER NOT NULL DEFAULT 0 CHECK (processed_rows >= 0 AND processed_rows <= accepted_rows),
    failed_rows     INTEGER NOT NULL DEFAULT 0 CHECK (failed_rows >= 0 AND failed_rows <= processed_rows),
    error_message   TEXT,
    created_at      TEXT    NOT NULL CHECK (created_at GLOB '????-??-??T??:??:??Z'),
    started_at      TEXT    CHECK (started_at IS NULL OR started_at GLOB '????-??-??T??:??:??Z'),
    finished_at     TEXT    CHECK (finished_at IS NULL OR finished_at GLOB '????-??-??T??:??:??Z')
);

CREATE INDEX idx_batch_status ON detection_batch (status);
CREATE INDEX idx_batch_created ON detection_batch (created_at);

CREATE TABLE detection (
    id                INTEGER PRIMARY KEY,
    detect_time       TEXT    NOT NULL CHECK (detect_time GLOB '????-??-??T??:??:??Z'),
    batch_id          INTEGER REFERENCES detection_batch(id) ON DELETE SET NULL,
    xgb_model_id      INTEGER,
    if_model_id       INTEGER,
    src_ip            TEXT,
    dst_ip            TEXT,
    src_port          INTEGER CHECK (src_port IS NULL OR src_port BETWEEN 0 AND 65535),
    dst_port          INTEGER CHECK (dst_port IS NULL OR dst_port BETWEEN 0 AND 65535),
    protocol          TEXT CHECK (protocol IS NULL OR protocol IN ('TCP', 'UDP')),
    xgb_label         TEXT    NOT NULL,
    xgb_confidence    REAL    NOT NULL CHECK (xgb_confidence BETWEEN 0 AND 1),
    xgb_attack_score  REAL    CHECK (xgb_attack_score IS NULL OR xgb_attack_score BETWEEN 0 AND 1),
    if_raw_score      REAL    NOT NULL,
    if_anomaly_score  REAL    NOT NULL CHECK (if_anomaly_score BETWEEN 0 AND 1),
    if_is_anomaly     INTEGER NOT NULL CHECK (if_is_anomaly IN (0, 1)),
    risk_level        TEXT    NOT NULL CHECK (risk_level IN ('low', 'medium', 'high')),
    hit_rule          TEXT    NOT NULL DEFAULT '[]' CHECK (json_valid(hit_rule) AND json_type(hit_rule) = 'array'),
    raw_features      TEXT    CHECK (raw_features IS NULL OR json_valid(raw_features)),
    run_mode          TEXT    NOT NULL CHECK (run_mode IN ('simulated', 'real'))
);

CREATE INDEX idx_detection_time ON detection (detect_time);
CREATE INDEX idx_detection_batch ON detection (batch_id);
CREATE INDEX idx_detection_risk ON detection (risk_level);
CREATE INDEX idx_detection_src_ip ON detection (src_ip);

CREATE TABLE defense_rule (
    id                  INTEGER PRIMARY KEY,
    detection_id        INTEGER REFERENCES detection(id) ON DELETE SET NULL,
    blocked_ip          TEXT    NOT NULL,
    risk_level          TEXT    NOT NULL CHECK (risk_level IN ('low', 'medium', 'high')),
    reason              TEXT    NOT NULL,
    ban_time            TEXT    NOT NULL CHECK (ban_time GLOB '????-??-??T??:??:??Z'),
    absolute_expire_at  TEXT    CHECK (absolute_expire_at IS NULL OR absolute_expire_at GLOB '????-??-??T??:??:??Z'),
    released_at         TEXT    CHECK (released_at IS NULL OR released_at GLOB '????-??-??T??:??:??Z'),
    backend_ref         TEXT,
    status              TEXT    NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'released')),
    operator            TEXT    NOT NULL CHECK (operator IN ('auto', 'manual')),
    run_mode            TEXT    NOT NULL CHECK (run_mode IN ('simulated', 'real')),
    CHECK ((status = 'active' AND released_at IS NULL) OR
           (status = 'released' AND released_at IS NOT NULL))
);

CREATE INDEX idx_defense_ip ON defense_rule (blocked_ip);
CREATE INDEX idx_defense_status ON defense_rule (status);
CREATE INDEX idx_defense_expire ON defense_rule (absolute_expire_at);
CREATE INDEX idx_defense_detection ON defense_rule (detection_id);
CREATE UNIQUE INDEX uq_defense_active_ip ON defense_rule (blocked_ip) WHERE status = 'active';

CREATE TABLE whitelist (
    id          INTEGER PRIMARY KEY,
    type        TEXT    NOT NULL CHECK (type IN ('ip', 'cidr')),
    value       TEXT    NOT NULL,
    remark      TEXT,
    created_at  TEXT    NOT NULL CHECK (created_at GLOB '????-??-??T??:??:??Z'),
    updated_at  TEXT    NOT NULL CHECK (updated_at GLOB '????-??-??T??:??:??Z'),
    enabled     INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    UNIQUE (type, value)
);

CREATE INDEX idx_whitelist_enabled ON whitelist (enabled);

CREATE TABLE audit_log (
    id                INTEGER PRIMARY KEY,
    action_time       TEXT    NOT NULL CHECK (action_time GLOB '????-??-??T??:??:??Z'),
    action            TEXT    NOT NULL CHECK (action IN ('add_rule', 'delete_rule', 'unban', 'rollback')),
    defense_rule_id   INTEGER REFERENCES defense_rule(id) ON DELETE SET NULL,
    target_ip         TEXT    NOT NULL,
    result            TEXT    NOT NULL CHECK (result IN ('success', 'failed')),
    detail            TEXT,
    operator          TEXT    NOT NULL CHECK (operator IN ('auto', 'manual')),
    run_mode          TEXT    NOT NULL CHECK (run_mode IN ('simulated', 'real'))
);

CREATE INDEX idx_audit_time ON audit_log (action_time);
CREATE INDEX idx_audit_rule ON audit_log (defense_rule_id);
CREATE INDEX idx_audit_target_ip ON audit_log (target_ip);
CREATE INDEX idx_audit_action ON audit_log (action);

CREATE TABLE fusion_rule (
    id                    INTEGER PRIMARY KEY,
    name                  TEXT    NOT NULL UNIQUE,
    xgb_decision          TEXT    NOT NULL CHECK (xgb_decision IN ('any', 'normal', 'attack')),
    if_decision           TEXT    NOT NULL CHECK (if_decision IN ('any', 'normal', 'anomaly')),
    min_xgb_confidence    REAL    CHECK (min_xgb_confidence IS NULL OR min_xgb_confidence BETWEEN 0 AND 1),
    min_if_anomaly_score  REAL    CHECK (min_if_anomaly_score IS NULL OR min_if_anomaly_score BETWEEN 0 AND 1),
    attack_classes        TEXT    NOT NULL DEFAULT '[]' CHECK (json_valid(attack_classes) AND json_type(attack_classes) = 'array'),
    risk_level            TEXT    NOT NULL CHECK (risk_level IN ('low', 'medium', 'high')),
    priority              INTEGER NOT NULL,
    enabled               INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    updated_at            TEXT    NOT NULL CHECK (updated_at GLOB '????-??-??T??:??:??Z')
);

CREATE UNIQUE INDEX uq_fusion_enabled_predicate ON fusion_rule (
    xgb_decision,
    if_decision,
    COALESCE(min_xgb_confidence, -1),
    COALESCE(min_if_anomaly_score, -1),
    attack_classes
) WHERE enabled = 1;

CREATE UNIQUE INDEX uq_fusion_enabled_priority ON fusion_rule (priority) WHERE enabled = 1;
CREATE INDEX idx_fusion_priority ON fusion_rule (enabled, priority);
