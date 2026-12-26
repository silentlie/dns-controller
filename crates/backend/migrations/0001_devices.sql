CREATE TABLE devices (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    ipv4 inet NOT NULL UNIQUE CHECK (family(ipv4) = 4 AND masklen(ipv4) = 32),
    block_ads boolean NOT NULL,
    apply_status text NOT NULL DEFAULT 'pending'
        CHECK (apply_status IN ('pending', 'applied', 'failed')),
    updated_at timestamptz NOT NULL DEFAULT now()
);
