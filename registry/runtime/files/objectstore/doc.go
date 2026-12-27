// Package objectstore keeps sealed objects in one bucket of an S3-compatible object store, for the files that leave the
// database of the service (ST-SUP-RP31-LC04). It is part of the file runtime (ST-SUP-RP31).
//
// It uses the few calls that the file runtime needs: put, get from an offset, delete and list of an object, the
// conditional write of the mark of the bucket's owner, and the reads of the settings of the bucket. Each request goes
// through the HTTPS client of the runtime library to one verified origin, is signed with AWS Signature Version 4,
// and follows no redirect. The package opens and seals nothing: the bytes come to it sealed.
package objectstore
