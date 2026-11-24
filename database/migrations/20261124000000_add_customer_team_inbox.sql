-- The kind:10050 inbox relays Keycast last published for each buyer team key, so the sweep at
-- start republishes only a team whose list changed or was never published. Design:
-- docs/synvya/customer-accounts.md §16. A row is written only after a relay accepted the event.
CREATE TABLE customer_team_inbox (
    stored_key_id INTEGER PRIMARY KEY REFERENCES stored_keys(id) ON DELETE CASCADE,
    relays TEXT NOT NULL,
    event_id CHAR(64) NOT NULL,
    published_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
