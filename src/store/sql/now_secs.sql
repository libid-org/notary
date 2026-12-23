-- The database's clock in whole Unix seconds: the moment every window is
-- taken at, whichever replica asks. The statement's time, not now(): that is
-- the transaction's start, which is before any wait for the client's lock.
SELECT floor(extract(epoch FROM statement_timestamp()))::bigint
