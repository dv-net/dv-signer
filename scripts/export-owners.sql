-- Export of dv-processing owners for `dv-signer admin import-owners`.
-- Stop processing first: owners and wallets created later are not in the file.
--
--   umask 077
--   psql "$PROCESSING_DSN" -XqAt -v ON_ERROR_STOP=1 -o owners.jsonl -f export-owners.sql
--
-- The file is equivalent to all mnemonics in the clear, even with seed
-- encryption on (the password is the owner id). Keep it 0600, destroy it after
-- the import. Secrets are base64 of the exact database text.
BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY;

SELECT json_build_object(
  'owner_id', o.id,
  'mnemonic', translate(encode(convert_to(o.mnemonic, 'UTF8'), 'base64'), E'\n', ''),
  'passphrase', translate(encode(convert_to(o.pass_phrase, 'UTF8'), 'base64'), E'\n', ''),
  'otp_data', translate(encode(convert_to(o.otp_data, 'UTF8'), 'base64'), E'\n', ''),
  'otp_secret', translate(encode(convert_to(o.otp_secret, 'UTF8'), 'base64'), E'\n', ''),
  'otp_confirmed', o.otp_confirmed,
  'hot', (SELECT coalesce(json_agg(json_build_object('blockchain', w.blockchain, 'address', w.address, 'sequence', w.sequence)), '[]')
          FROM hot_wallets w WHERE w.owner_id = o.id),
  'processing', (SELECT coalesce(json_agg(json_build_object('blockchain', w.blockchain, 'address', w.address, 'sequence', w.sequence)), '[]')
          FROM processing_wallets w WHERE w.owner_id = o.id),
  'cold', (SELECT coalesce(json_agg(json_build_object('blockchain', w.blockchain, 'address', w.address)), '[]')
          FROM cold_wallets w WHERE w.owner_id = o.id AND w.is_active)
)
FROM owners o
ORDER BY o.created_at, o.id;

COMMIT;
