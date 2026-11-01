-- 018 — TRUNCATE is not a DELETE, and `003`'s append-only guard only spoke to DELETE.
--
-- `audit_events_append_only` is a `BEFORE UPDATE OR DELETE … FOR EACH ROW` trigger. Postgres also
-- supports statement-level TRUNCATE triggers, and there is none: the catalogue answers
-- `has_table_privilege('ari','ari.audit_events','TRUNCATE') = true` for the table owner while
-- `pg_trigger` reports zero TRUNCATE triggers on the table. So the one statement that removes every
-- tenant's entire history in a single call was never in the set of things "append-only" meant.
--
-- `ari_app` cannot TRUNCATE (`008`'s grants say so — verified, not assumed), so this is not a hole an
-- application credential can walk through. The reason to close it anyway is the shape of the guard
-- `003` chose. Deleting a row there requires a *stated* decision — `SET LOCAL ari.audit_maintenance =
-- 'amend'`, which cannot outlive its transaction, and which the header describes as "narrower than
-- the workaround it replaces". TRUNCATE required no statement at all: an unremarkable DML-adjacent
-- command, not a maintenance act, invisible to the audit trail it bypasses, and one keystroke from a
-- session that was opened for a different purpose.
--
-- The guard therefore honours the same flag. That is deliberate: an operator who has stated that they
-- are amending the trail can also empty it, and a guard that refused them would only push the act into
-- a `DROP TRIGGER`, which no row-level defence can prevent and which leaves DDL in the history. A
-- trigger that can be bypassed by stating intent is a gate; one that cannot is a reason to bypass it.

BEGIN;

CREATE OR REPLACE FUNCTION ari.reject_audit_truncate() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF COALESCE(current_setting('ari.audit_maintenance', true), '') = 'amend' THEN
    RETURN NULL;
  END IF;
  -- Same wording and same SQLSTATE as `reject_audit_mutation`, so an operator reading the error has
  -- one vocabulary to learn, and the tests that assert `/append-only/` keep their meaning.
  RAISE EXCEPTION 'audit_events is append-only: % is not permitted', TG_OP
    USING ERRCODE = 'insufficient_privilege';
END;
$$;

DROP TRIGGER IF EXISTS audit_events_no_truncate ON ari.audit_events;
CREATE TRIGGER audit_events_no_truncate
  BEFORE TRUNCATE ON ari.audit_events
  FOR EACH STATEMENT EXECUTE FUNCTION ari.reject_audit_truncate();

COMMIT;
