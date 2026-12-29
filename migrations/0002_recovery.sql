ALTER TABLE users ADD COLUMN recovery_salt TEXT;
ALTER TABLE users ADD COLUMN recovery_iterations INTEGER;
ALTER TABLE users ADD COLUMN recovery_auth_hash TEXT;
ALTER TABLE users ADD COLUMN recovery_iv TEXT;
ALTER TABLE users ADD COLUMN recovery_ciphertext TEXT;
ALTER TABLE users ADD COLUMN recovery_updated_at TEXT;
