// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"slices"
	"strings"

	"github.com/go-krb5/krb5/crypto"
	"github.com/go-krb5/krb5/iana/etypeID"
)

func splitETypeList(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool {
		return r == ' ' || r == '\t' || r == '\r' || r == '\n' || r == ','
	})
}

func etypeByName(name string) (int32, bool) {
	// MIT krb5's names take precedence over the IANA names because the two disagree: MIT krb5 gives des3-cbc-sha1 and
	// des3-hmac-sha1 to des3-cbc-sha1-kd, the only triple DES type it implements.
	for n, id := range mitETypeNames {
		if strings.EqualFold(n, name) {
			return id, true
		}
	}

	for n, id := range etypeID.ETypesByName {
		if strings.EqualFold(n, name) {
			return id, true
		}
	}

	return 0, false
}

func weakEType(id int32) bool {
	for name := range strings.FieldsSeq(WeakETypeList) {
		if w, ok := etypeByName(name); ok && w == id {
			return true
		}
	}

	return false
}

// MS-KILE §3.1.1.6 (INFO / PARTIAL): the encryption types that are supported can be configured, but as names and not as
// these flags. RC4 is not among the default ones unless it is registered.
func parseETypes(words []string, allowWeak bool) []int32 {
	var ids []int32

	mod := func(id int32, add bool) {
		// The crypto registry, not this package, decides what is supported: an application that unregisters an
		// encryption type must not have it advertised to the KDC, and one that registers an additional
		// implementation must be able to name it here.
		//
		// ASVS v5.0.0-11.3.2 (L1 / FULL): single DES and the export types are withheld unless allow_weak_crypto is set.
		if !allowWeak && weakEType(id) {
			return
		}

		// ASVS v5.0.0-9.1.2 (L1 / FULL): only types in the registry are asked for.
		// RFC4556 §3.1.4 (SHOULD / NONE): the numbers of CMS algorithms, such as rsaEncryption-EnvOID, are dropped here
		// and never sent.
		if _, err := crypto.GetEType(id); err != nil {
			return
		}

		i := slices.Index(ids, id)

		switch {
		case add && i < 0:
			ids = append(ids, id)
		case !add && i >= 0:
			ids = slices.Delete(ids, i, i+1)
		}
	}

	for _, word := range words {
		add := true

		if word != "" && (word[0] == '+' || word[0] == '-') {
			add = word[0] == '+'
			word = word[1:]
		}

		for _, id := range etypeWord(word) {
			mod(id, add)
		}
	}

	return ids
}

func etypeWord(word string) []int32 {
	if strings.EqualFold(word, "DEFAULT") {
		ids := make([]int32, 0, len(defaultETypeNames))

		for _, name := range defaultETypeNames {
			id, _ := etypeByName(name)
			ids = append(ids, id)
		}

		return ids
	}

	if family, ok := mitETypeFamilies[strings.ToLower(word)]; ok {
		return family
	}

	if id, ok := etypeByName(word); ok {
		return []int32{id}
	}

	return nil
}
