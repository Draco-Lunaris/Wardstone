-- Migration 013: lanes (PQC algorithm agility).
--
-- A profile's revision is bound to ONE issuing CA, so a tenant can run
-- several algorithm "lanes" side by side (an RSA-2048 lane for legacy
-- clients next to a P-384 or RSA-4096 lane) with each profile pinning both
-- its leaf key type and the CA that signs it.
--
--   1. CA key types move to the registry's hyphen spelling
--      (`ecdsa_p256` -> `ecdsa-p256`), the one spelling every
--      `KeyAlg::from_id` accepts.
--   2. `profile_revisions` gains `tenant_id` (copied from `profiles`, so a
--      revision is attributable to a tenant without a join) and
--      `issuing_ca_id`, tied together by a composite FK to
--      `cas (id, tenant_id)` -- the invariant-7 pattern: a revision can
--      never name another tenant's CA. DEFERRABLE INITIALLY DEFERRED so a
--      transaction may create the CA and the revision in either order.
--   3. Every non-legacy revision must carry an issuing CA; legacy
--      (display-only, migration 008) rows may not.
--   4. `profiles.active` lets an operator retire a lane: an inactive
--      profile refuses NEW issuance while its certificates still revoke
--      and appear in the CRL.

UPDATE cas SET key_type = 'ecdsa-p256' WHERE key_type = 'ecdsa_p256';

ALTER TABLE profile_revisions ADD COLUMN tenant_id uuid;
UPDATE profile_revisions r
   SET tenant_id = p.tenant_id
  FROM profiles p
 WHERE p.id = r.profile_id;
ALTER TABLE profile_revisions ALTER COLUMN tenant_id SET NOT NULL;
ALTER TABLE profile_revisions
    ADD CONSTRAINT profile_revisions_tenant_id_fkey
    FOREIGN KEY (tenant_id) REFERENCES tenants(id);

ALTER TABLE profile_revisions ADD COLUMN issuing_ca_id uuid;

-- Backfill: each existing non-legacy revision is bound to its tenant's
-- first root CA (oldest by creation).
UPDATE profile_revisions r
   SET issuing_ca_id = (SELECT c.id
                          FROM cas c
                         WHERE c.tenant_id = r.tenant_id
                           AND c.is_root
                         ORDER BY c.created_at, c.id
                         LIMIT 1)
 WHERE NOT r.is_legacy;

ALTER TABLE profile_revisions
    ADD CONSTRAINT profile_revisions_issuing_ca_fk
    FOREIGN KEY (issuing_ca_id, tenant_id) REFERENCES cas (id, tenant_id)
    DEFERRABLE INITIALLY DEFERRED;

ALTER TABLE profile_revisions
    ADD CONSTRAINT profile_revisions_issuing_ca_required
    CHECK (is_legacy OR issuing_ca_id IS NOT NULL);

ALTER TABLE profiles ADD COLUMN active boolean NOT NULL DEFAULT true;
