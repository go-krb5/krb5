// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

// Package config implements KRB5 client and service configuration as described at
// https://web.mit.edu/kerberos/krb5-latest/doc/admin/conf_files/krb5_conf.html.
//
// The file is read as MIT krb5's profile library reads it. Lines whose first non-blank character is '#' or ';' are
// comments, and nothing else is: a '#' or ';' later in a line is part of the value. Sections and subsections that
// appear more than once are merged, and where a relation that takes a single value appears more than once the first
// value is used. The include and includedir directives are honoured, and a '*' after a section header, a tag or a
// closing brace marks it final.
package config
