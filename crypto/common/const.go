// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package common

// MaxS2KIterations bounds the PBKDF2 iteration count that string-to-key will accept from a string-to-key
// parameter.
//
// ASVS v5.0.0-2.4.1, v5.0.0-15.2.2: Resource demanding work is limited, as the KDC chooses the count and could
// otherwise ask for 2^32 iterations. The limit leaves room for the 600,000 or more that ASVS v5.0.0-11.4.4 asks for.
const MaxS2KIterations = 5000000
