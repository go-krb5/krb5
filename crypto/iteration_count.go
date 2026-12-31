// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package crypto

import (
	"fmt"

	"github.com/go-krb5/krb5/crypto/etype"
	"github.com/go-krb5/krb5/crypto/rfc3962"
)

// AllowIterationCountsBelowDefault sets whether string-to-key accepts a PBKDF2 iteration count below the encryption
// type's default, 4096 for the RFC 3962 types and 32768 for the RFC 6803 and RFC 8009 types. It is false unless set, and such a
// count is then refused.
//
// The string-to-key parameters reach a client in PA-ETYPE-INFO2 before pre-authentication, where nothing authenticates
// them, so a KDC or an attacker posing as one chooses the count. A client that accepts a low count derives its key with
// little work and then encrypts its pre-authentication timestamp under it, giving the attacker material for an offline
// dictionary attack thousands of times cheaper than at the default. RFC 3962 Section 8 and RFC 8009 Section 8 treat the
// count as the work an attacker must do:
//
//   - https://www.rfc-editor.org/rfc/rfc3962#section-8
//   - https://www.rfc-editor.org/rfc/rfc8009#section-8
//
// Refusing such counts is a local limit, which RFC 3962 Section 4 allows implementations to set, and MIT krb5 refuses
// them in the same way with KRB5_ERR_BAD_S2K_PARAMS ("Invalid key generation parameters from KDC"). RFC 3962 Section 4
// can express counts from 1, and its test vectors use counts of 1 and 2:
//
//   - https://www.rfc-editor.org/rfc/rfc3962#section-4
//
// Set this to true only to interoperate with a realm whose keys use a lower count. Call it during application start
// up; it applies to every string-to-key of an RFC 3962, RFC 6803 or RFC 8009 encryption type, including those for keytabs.
//
// ASVS v5.0.0-11.4.4 (L2 / PARTIAL): a count below the default is refused unless this is set. An application which sets
// it lets the KDC, or an attacker posing as one, choose as little as one iteration.
func AllowIterationCountsBelowDefault(b bool) {
	allowIterationCountsBelowDefault.Store(b)
}

func checkIterationCount(e etype.EType, s2kparams string) error {
	// Accepting a count below the default is interoperability with realms that use one when allowed, and RFC 3962
	// Section 8 treats the count as the work an attacker must do: https://www.rfc-editor.org/rfc/rfc3962#section-8
	if allowIterationCountsBelowDefault.Load() {
		return nil
	}

	i, err := rfc3962.S2KparamsToIterations(s2kparams)
	if err != nil {
		return err
	}

	d, err := rfc3962.S2KparamsToIterations(e.GetDefaultStringToKeyParams())
	if err != nil {
		return err
	}

	//
	// ASVS v5.0.0-11.4.4 (L2 / PARTIAL): a KDC reply, which nothing authenticates yet, cannot ask for fewer iterations
	// than the default. That is 4096 or 32768, where ASVS has 600,000 or more. It cannot be raised, as KDCs use these.
	// RFC3961 §3 (INFO / FULL): parameters that weaken the key are refused, unless AllowIterationCountsBelowDefault
	// is set.
	// RFC3962 §8 (INFO / PARTIAL): a low count from a spoofed reply is refused, but a site can only turn this off, not
	// set another minimum.
	// RFC6803 §8 (INFO / PARTIAL): the same goes for Camellia.
	if i < d {
		return fmt.Errorf("s2kparams requests %d iterations, fewer than the default of %d for encryption type %d", i, d, e.GetETypeID())
	}

	return nil
}
