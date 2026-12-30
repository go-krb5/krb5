// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

// Command specledger generates the ledger of how the library implements each requirement of the specifications it is written
// against, from the comments in the code which refer to them. It has a summary with what is missing in LEDGER.md, and a page for
// each specification in docs/ledger. Run it from the root of the repository after changing a comment:
//
//	go run ./internal/cmd/specledger
//
// A comment has one of the following forms, and applies to the code it precedes. The note can continue on further lines:
//
//	// RFCXXXX §x.x.x (<Qualifier> / <Status>): <Note>
//	// draft-ietf-name-00 §x.x.x (<Qualifier> / <Status>): <Note>
//	// MS-XXXX §x.x.x (<Qualifier> / <Status>): <Note>
//	// ASVS v5.0.0-x.x.x (<Level> / <Status>): <Note>
//
// The qualifier is one of MUST, RECOMMENDED, SHOULD, MAY, or INFO, and the level is one of L1, L2, or L3. The status is one of
// FULL, PARTIAL, or NONE. For ASVS it can also be SCOPE, which is a requirement for the application rather than the library.
//
// The catalog has the documents in index.csv, and the requirements of each in a file of its own. A requirement which no
// comment refers to has a status and a reason there: NONE if the library has nothing for it, SCOPE as above, or N/A if it is for
// something other than this library. It is an error if a comment refers to a requirement which is not in the catalog, or if a
// requirement has neither a comment nor a status.
package main
