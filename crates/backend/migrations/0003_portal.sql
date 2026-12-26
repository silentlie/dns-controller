ALTER TABLE devices
    ADD COLUMN block_tracking boolean NOT NULL DEFAULT false,
    ADD COLUMN allow_domains text[] NOT NULL DEFAULT '{}',
    ADD COLUMN block_domains text[] NOT NULL DEFAULT '{}',
    ADD COLUMN bypass_until timestamptz;
