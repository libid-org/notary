-- One row for each window, $3 seconds long from $4, in Unix seconds. A statement
-- updates a row once, so no two may be the same: `WindowLimits::at` gives one
-- window for each length.
INSERT INTO notary_windows (client_key, dimension, window_secs, window_start, units)
SELECT $1, $2, w.secs, to_timestamp(w.start), $5
FROM unnest($3::bigint[], $4::bigint[]) AS w (secs, start)
ON CONFLICT (client_key, dimension, window_secs, window_start)
DO UPDATE SET units = notary_windows.units + EXCLUDED.units
