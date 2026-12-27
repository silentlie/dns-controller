ALTER TABLE devices
    ADD COLUMN block_malware boolean NOT NULL DEFAULT false,
    ADD COLUMN block_adult boolean NOT NULL DEFAULT false,
    ADD COLUMN block_gambling boolean NOT NULL DEFAULT false;
