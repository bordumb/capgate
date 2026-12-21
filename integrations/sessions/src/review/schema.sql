CREATE TABLE workspace(id TEXT PRIMARY KEY, head INTEGER NOT NULL, clock INTEGER NOT NULL, owner INTEGER NOT NULL, reviewer BLOB NOT NULL);
CREATE TABLE published(
    revision INTEGER NOT NULL, path TEXT NOT NULL, directory INTEGER NOT NULL,
    mode INTEGER NOT NULL, data BLOB NOT NULL, PRIMARY KEY(revision,path)
);
CREATE TABLE session(
    id TEXT PRIMARY KEY, base INTEGER NOT NULL, scope TEXT NOT NULL,
    rights INTEGER NOT NULL, expires INTEGER NOT NULL, revoked INTEGER NOT NULL DEFAULT 0,
    review TEXT, manifest TEXT, terminal TEXT, result INTEGER,
    edit_count INTEGER NOT NULL DEFAULT 0 CHECK(edit_count >= 0)
);
CREATE TABLE private_entry(
    inode INTEGER PRIMARY KEY AUTOINCREMENT, session TEXT NOT NULL REFERENCES session(id),
    path TEXT NOT NULL, directory INTEGER NOT NULL, mode INTEGER NOT NULL, data BLOB NOT NULL,
    UNIQUE(session,path)
);
CREATE TABLE history(
    id INTEGER PRIMARY KEY, session TEXT NOT NULL REFERENCES session(id), stamp INTEGER NOT NULL,
    actor INTEGER NOT NULL, event TEXT NOT NULL, target TEXT NOT NULL
);
CREATE INDEX history_by_session ON history(session);
CREATE TABLE decision(
    request TEXT PRIMARY KEY, session TEXT NOT NULL REFERENCES session(id), actor INTEGER NOT NULL,
    review TEXT NOT NULL, operation TEXT NOT NULL, result INTEGER NOT NULL, signature BLOB NOT NULL
);
CREATE TABLE test_run(
    run TEXT PRIMARY KEY, session TEXT NOT NULL REFERENCES session(id),
    review TEXT NOT NULL, digest TEXT NOT NULL, plan TEXT NOT NULL,
    actor INTEGER NOT NULL, exit_code INTEGER CHECK(exit_code BETWEEN 0 AND 255)
);
CREATE INDEX test_by_session ON test_run(session);
