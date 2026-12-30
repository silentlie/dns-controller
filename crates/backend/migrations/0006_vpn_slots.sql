CREATE TABLE vpn_servers (
    id text PRIMARY KEY,
    provider text NOT NULL,
    country_code text NOT NULL CHECK (char_length(country_code) = 2 AND country_code = upper(country_code)),
    country_name text NOT NULL,
    hostname text NOT NULL,
    ip inet NOT NULL CHECK (family(ip) = 4 AND masklen(ip) = 32),
    port integer NOT NULL CHECK (port BETWEEN 1 AND 65535),
    proto text NOT NULL CHECK (proto IN ('tcp', 'udp')),
    cipher text,
    auth text,
    score bigint NOT NULL DEFAULT 0,
    ping_ms integer,
    speed_bps bigint NOT NULL DEFAULT 0,
    sessions integer NOT NULL DEFAULT 0,
    uptime_ms bigint NOT NULL DEFAULT 0,
    healthy boolean NOT NULL DEFAULT true,
    fetched_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX vpn_servers_country_rank_idx
    ON vpn_servers (provider, country_code, healthy, score DESC, ping_ms ASC NULLS LAST, speed_bps DESC);

CREATE TABLE vpn_slots (
    slot_id text PRIMARY KEY,
    instance_uuid uuid NOT NULL UNIQUE,
    alias_name text NOT NULL UNIQUE,
    desired_country text CHECK (desired_country IS NULL OR (char_length(desired_country) = 2 AND desired_country = upper(desired_country))),
    desired_server_id text REFERENCES vpn_servers(id) ON DELETE SET NULL,
    active_server_id text REFERENCES vpn_servers(id) ON DELETE SET NULL,
    exit_ip inet CHECK (exit_ip IS NULL OR (family(exit_ip) = 4 AND masklen(exit_ip) = 32)),
    state text NOT NULL DEFAULT 'idle' CHECK (state IN ('idle', 'switching', 'connected', 'failed')),
    last_error text,
    updated_at timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE vpn_preferences
    ADD COLUMN provider text NOT NULL DEFAULT 'vpngate',
    ADD COLUMN country_code text CHECK (country_code IS NULL OR (char_length(country_code) = 2 AND country_code = upper(country_code))),
    ADD COLUMN server_mode text NOT NULL DEFAULT 'auto' CHECK (server_mode IN ('auto', 'pinned')),
    ADD COLUMN pinned_server_id text REFERENCES vpn_servers(id) ON DELETE SET NULL,
    ADD COLUMN assigned_slot_id text REFERENCES vpn_slots(slot_id) ON DELETE SET NULL;
