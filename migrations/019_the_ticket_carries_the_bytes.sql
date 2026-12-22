-- 019 — the ticket carries the bytes it names.
--
-- `017` gave a ticket `signing_digest`, `bytes_sha256` and `byte_length`: three claims about a
-- payload nobody could produce. That was deliberate — the columns made Invariant 3 *statable* —
-- but a claim needs something to be checked against. The signing plane now verifies a presented
-- transaction against the authorized bytes (`@ari/chain-evm`'s `verifyEvmArtifact`, called from
-- `redeemAndSign` before the ticket is spent), and the decision plane is what presents them: on
-- the first delivery from the payload it just constructed, and again on a retry, read from here.
--
-- Stored rather than rebuilt. Re-deriving the payload on a retry would ask whatever encoder is
-- deployed *then* to agree with the one that wrote the ticket, and a deploy that changed fee or
-- calldata construction would produce different bytes under the same ticket id — refused at the
-- signer as a mismatch, which is safe, but it would make an idempotent retry fail for a reason
-- the agent never caused. The row holds the bytes the digests were taken over, so a retry
-- presents exactly what was authorized, whatever the code says today.
--
-- Nullable, for the reason `017`'s columns are: rows minted before this migration are
-- already-spent history, backfilling them would mean inventing bytes nobody recorded, and a
-- NOT NULL would make this migration unreplayable against a database that already holds tickets
-- (`tests/security/global-setup.ts` replays every migration on every run). Presence is the
-- application's rule instead — `ChainArtifact.bytes` is required, so `mintTicket` cannot write a
-- row without them — which is the half that can be enforced without guessing.

BEGIN;

ALTER TABLE ari.signing_tickets
  ADD COLUMN IF NOT EXISTS artifact_bytes bytea;

-- Shape only, and only when present: a zero-length payload is not a transaction, and a row that
-- bound one would reach the signer as a refusal that names a *mismatch* when the truth is "no
-- bytes were ever here". Presence is deliberately not in this constraint — see the header.
ALTER TABLE ari.signing_tickets DROP CONSTRAINT IF EXISTS signing_tickets_artifact_bytes_shape;
ALTER TABLE ari.signing_tickets ADD CONSTRAINT signing_tickets_artifact_bytes_shape
  CHECK (artifact_bytes IS NULL OR octet_length(artifact_bytes) > 0);

-- Recreated from `017` with one column added to the compared list. The rule is unchanged: after
-- minting, `redeemed_at` is the only field that may move, and only from NULL to a timestamp.
-- The reason for the recreation is `017`'s own: a column added here and not named in this
-- function would be editable, and `artifact_bytes` is the one column whose silent edit would
-- make the signer verify a presentation against bytes the authorization never covered.
CREATE OR REPLACE FUNCTION ari.signing_ticket_is_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.id            IS DISTINCT FROM OLD.id
     OR NEW.decision_id IS DISTINCT FROM OLD.decision_id
     OR NEW.org_id       IS DISTINCT FROM OLD.org_id
     OR NEW.wallet_id    IS DISTINCT FROM OLD.wallet_id
     OR NEW.digest       IS DISTINCT FROM OLD.digest
     OR NEW.chain        IS DISTINCT FROM OLD.chain
     OR NEW.signing_digest IS DISTINCT FROM OLD.signing_digest
     OR NEW.tx_digest    IS DISTINCT FROM OLD.tx_digest
     OR NEW.bytes_sha256 IS DISTINCT FROM OLD.bytes_sha256
     OR NEW.byte_length   IS DISTINCT FROM OLD.byte_length
     OR NEW.artifact_bytes IS DISTINCT FROM OLD.artifact_bytes
     OR NEW.created_at   IS DISTINCT FROM OLD.created_at THEN
    RAISE EXCEPTION 'ticket % is not editable: what it authorises is fixed at minting', OLD.id
      USING ERRCODE = 'check_violation';
  END IF;

  IF NEW.expires_at_ms IS DISTINCT FROM OLD.expires_at_ms THEN
    RAISE EXCEPTION 'ticket % seals an expiry of %; it is not moved to %',
      OLD.id, OLD.expires_at_ms, NEW.expires_at_ms
      USING ERRCODE = 'check_violation';
  END IF;

  IF OLD.redeemed_at IS NOT NULL AND NEW.redeemed_at IS DISTINCT FROM OLD.redeemed_at THEN
    RAISE EXCEPTION 'ticket % was redeemed at % and does not become spendable again',
      OLD.id, OLD.redeemed_at
      USING ERRCODE = 'check_violation';
  END IF;

  RETURN NEW;
END;
$$;

COMMIT;
