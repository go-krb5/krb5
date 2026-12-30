// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package common

// MaxS2KIterations bounds the PBKDF2 iteration count that string-to-key will accept from a string-to-key
// parameter.
//
// ASVS v5.0.0-15.2.2 (L2 / FULL): the KDC chooses the count and could otherwise ask for 2^32 iterations. The limit
// leaves room for the number that ASVS has as the minimum.
// RFC3962 §4 (SHOULD / FULL): the limit is above the 50,000 that it has to be at least.
// RFC3962 §8 (INFO / PARTIAL): the limit protects the client from a spoofed count, but a site cannot configure it.
// RFC6803 §6 (INFO / FULL): the count is limited as RFC 3962 allows.
const MaxS2KIterations = 5000000
