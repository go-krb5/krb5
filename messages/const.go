// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package messages

// maxTransitedLength bounds the transited field that is decoded, which comes from KDCs of other realms.
const maxTransitedLength = 4096
