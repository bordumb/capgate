-- Derived on first editor open, including existing pilot stores.
CREATE TABLE IF NOT EXISTS edit_usage(
    session TEXT PRIMARY KEY REFERENCES session(id),
    entries INTEGER NOT NULL CHECK(entries>=0),
    bytes INTEGER NOT NULL CHECK(bytes>=0)
);
