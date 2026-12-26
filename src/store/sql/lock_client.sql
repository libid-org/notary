-- One client's counts change under one lock: two racers would both see room.
-- Answers the database's clock in whole Unix seconds. The row that carries it
-- passes the filter once the lock is held, so the clock is read after the wait.
WITH held AS MATERIALIZED (SELECT pg_advisory_xact_lock(hashtext($1)::bigint) AS lock)
SELECT floor(extract(epoch FROM clock_timestamp()))::bigint FROM held WHERE lock IS NOT NULL
