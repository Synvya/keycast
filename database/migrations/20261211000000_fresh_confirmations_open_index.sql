-- Synvya. The open fresh confirmations of one member for one request.
-- Design: store-api-contract.md §14.3 in the Synvya docs repo.
--
-- A team change sent again reuses an open confirmation with the same member, action and digest
-- instead of making a new one (api/src/api/http/confirmations.rs). This index serves that lookup.
CREATE INDEX idx_fresh_confirmations_open
    ON fresh_confirmations (tenant_id, member_pubkey, digest)
    WHERE spent_at IS NULL;
