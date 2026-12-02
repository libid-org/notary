-- The window $3 seconds long that started at $4, in Unix seconds.
SELECT units FROM notary_windows
WHERE client_key = $1 AND dimension = $2 AND window_secs = $3
  AND window_start = to_timestamp($4::bigint)
