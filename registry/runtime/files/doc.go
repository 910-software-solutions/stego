// Package files keeps the files that belong to a row (ST-SUP-RP31, decision ST-SUP-Q320). It is one package of the
// runtime module of STEGO.
//
// A file is stored in sealed pieces of PieceBytes. Each file has a random key of its own, which the key ring of the
// service seals, so a dump of the database without the key ring shows no file, and a delete of the record makes the
// pieces unreadable. The record of a file is there before its first byte, in the state staged; Put makes it
// ready in the transaction that sets it on its row. Put stores a small file with its record in one step, in the same way.
//
// The store in this package is the database of the service: the tables files, chunks and usage of the schema
// stego_files, which Migration makes, each owned by a tenant with forced row-level security. A caller gives each
// function its transaction, whose tenant setting names the tenant. No function begins or ends a transaction, and
// none decides a permission: the command runtime and the generated routes do both.
//
// The package also checks a media type by the first bytes of a file (Types) and the safe name of a file (SafeName).
package files
