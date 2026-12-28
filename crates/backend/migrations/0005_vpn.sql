CREATE TABLE vpn_preferences (
    ipv4 inet PRIMARY KEY CHECK (family(ipv4)=4 AND masklen(ipv4)=32),
    enabled boolean NOT NULL,
    revision bigint NOT NULL DEFAULT 1,
    status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','applied','failed')),
    checked_at timestamptz
);
