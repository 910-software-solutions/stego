// Package limit is the limits runtime of the runtime library (ST-SUP-RP32): the limits that protect the capacity of a
// service. Rates holds the token buckets of the callers and of the tenants of one process in bounded memory, Share the
// places of a pool that tenants share, with a line for each tenant, and Slots places with no line. A limit that
// protects a secret or a stock, such as the wrong attempts on a secret field or the new tenants of an hour, does not
// belong here: it counts in the database, in the transaction of the thing that it counts. A restart of the process
// empties each count, and each process counts for itself.
//
// It is a library, not a framework (ST-STD-RUNTIME-R01): it opens no connection, reads no setting, writes no log line
// and owns no main loop.
package limit
