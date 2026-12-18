-- History import admission: the tenant setting, live-capture boundaries,
-- import leases, and the tenant history rate. See docs/history-import.md.

-- The device a sensor runs on, the same for every sensor there. The OS
-- installation ID comes first because a per-user Linux sensor cannot read
-- the DMI serial number or UUID.
CREATE FUNCTION history_device_key(machine_id text, hardware_uuid text, serial_number text, sensor_id uuid)
RETURNS text LANGUAGE sql IMMUTABLE PARALLEL SAFE AS $$
    SELECT CASE WHEN machine_id<>'' THEN 'machine:'||machine_id
                WHEN hardware_uuid<>'' THEN 'hardware:'||hardware_uuid
                WHEN serial_number<>'' THEN 'serial:'||serial_number
                ELSE 'sensor:'||sensor_id::text END
$$;
CREATE INDEX sensors_history_device_idx
    ON sensors(tenant_id,history_device_key(machine_id,hardware_uuid,serial_number,id));

CREATE TABLE tenant_history_import (
    tenant_id uuid PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
    enabled boolean NOT NULL DEFAULT false,
    lookback_days integer NOT NULL DEFAULT 30 CHECK (lookback_days BETWEEN 1 AND 365),
    paused boolean NOT NULL DEFAULT false,
    version integer NOT NULL DEFAULT 1,
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

-- Home directories each history-capable sensor reports reading.
CREATE TABLE sensor_history_homes (
    sensor_id uuid NOT NULL REFERENCES sensors(id) ON DELETE CASCADE,
    tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    home text NOT NULL CHECK (length(home) BETWEEN 1 AND 512),
    first_reported_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (sensor_id,home)
);

-- The earliest live (not imported) native event per sensor and product.
CREATE TABLE sensor_live_products (
    sensor_id uuid NOT NULL REFERENCES sensors(id) ON DELETE CASCADE,
    tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    product text NOT NULL,
    first_live_at timestamptz NOT NULL,
    PRIMARY KEY (sensor_id,product)
);
-- No sensor sent imported history before this migration, so native agent
-- activity so far was captured live.
INSERT INTO sensor_live_products(sensor_id,tenant_id,product,first_live_at)
SELECT sensor_id,(array_agg(tenant_id))[1],product,min(first_seen)
FROM agents WHERE has_native_activity AND product<>'' GROUP BY sensor_id,product;

-- At most one sensor imports a source scope (device key and home) at a time.
CREATE TABLE history_import_leases (
    tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    device_key text NOT NULL,
    home text NOT NULL,
    sensor_id uuid NOT NULL UNIQUE REFERENCES sensors(id) ON DELETE CASCADE,
    granted_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id,device_key,home)
);

-- Token bucket for the tenant-wide history event rate.
CREATE TABLE history_import_rates (
    tenant_id uuid PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
    tokens double precision NOT NULL,
    updated_at timestamptz NOT NULL
);
