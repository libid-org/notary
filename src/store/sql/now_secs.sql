-- The database's clock in whole Unix seconds: the moment every window is
-- taken at, whichever replica asks.
SELECT floor(extract(epoch FROM statement_timestamp()))::bigint
