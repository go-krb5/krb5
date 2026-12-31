// SPDX-FileCopyrightText: 2018 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"fmt"
	"math/rand/v2"
	"net"
	"strconv"
	"strings"

	"github.com/go-krb5/x/dns"
)

// GetKDCs returns the count of KDCs available and a map of KDC host names keyed on preference order.
func (c *Config) GetKDCs(realm string, tcp bool) (int, map[int]string, error) {
	if realm == "" {
		realm = c.LibDefaults.DefaultRealm
	}

	kdcs := make(map[int]string)

	var count int

	var ks []string

	for _, r := range c.Realms {
		if r.Realm != realm {
			continue
		}

		// RFC4120 §7.2.3 (MUST / FULL): the KDCs of a realm can be given in the configuration, and are looked up in DNS
		// otherwise.
		ks = r.KDC
	}

	count = len(ks)

	if count > 0 {
		kdcs = randServOrder(ks)
		return count, kdcs, nil
	}

	// ASVS v5.0.0-13.2.4 (L2 / FULL): with dns_lookup_kdc = false, only the KDCs in the configuration are contacted.
	if !c.LibDefaults.DNSLookupKDC {
		return count, kdcs, fmt.Errorf("no KDCs defined in configuration for realm %s", realm)
	}

	proto := protoUDP
	if tcp {
		proto = protoTCP
	}

	// ASVS v5.0.0-13.2.4 (L2 / PARTIAL): by default DNS, which isn't authenticated, names the KDCs of a realm the
	// configuration lists none for. A false KDC can't issue tickets that the client accepts, but it sees and can answer
	// its requests.
	// RFC6251 §4 (INFO / NONE): the _kerberos-tls records of KDCs that support STARTTLS are not looked up.
	// RFC4120 §3.3.1 (MAY / NONE): the list of KDCs could also be made from the name of the realm. It comes from the
	// configuration or DNS SRV records.
	// RFC4120 §7.2.3.2 (INFO / PARTIAL): the records for either transport are looked up. The realm is not given as an
	// absolute name, so the search domains of the resolver can be tried after it.
	// RFC4120 §7.2.3.3 (INFO / FULL): the records are ordered by priority and weight.
	// RFC2782 §5 (SHOULD / PARTIAL): records of the same priority are ordered at random by their weight. One with
	// weight 0 always comes after those with more, where it should have a very small chance to be first.
	// RFC2782 §5 (INFO / FULL): a record with the target "." is not used, so that a service is not available if there
	// is no other.
	// RFC2782 §9 (SHOULD / PARTIAL): the records are looked up and ordered as described. Without any, the address of
	// the realm name itself is not tried, as RFC 4120 has no such rule.
	// RFC2782 §10 (MUST / FULL): all records of the reply are read.
	// RFC2782 §10 (SHOULD / FULL): the service and transport are looked up by their names.
	// MS-KILE §2.1 (SHOULD / PARTIAL): KDCs from DNS are contacted by their names, but the configuration can list IP
	// addresses.
	// MS-KILE §3.2.3 (MUST / FULL): the KDCs are found with SRV records when the configuration has none for the realm.
	index, addrs, err := dns.OrderedSRV(svcKerberos, proto, realm)
	if err != nil {
		return count, kdcs, err
	}

	if len(addrs) < 1 {
		return count, kdcs, fmt.Errorf("no KDC SRV records found for realm %s", realm)
	}

	count = index

	for k, v := range addrs {
		// RFC2782 §8 (INFO / FULL): the port is the one of the record.
		kdcs[k] = strings.TrimRight(v.Target, ".") + ":" + strconv.Itoa(int(v.Port))
	}

	return count, kdcs, nil
}

// GetKpasswdServers returns the count of kpasswd servers available and a map of kpasswd host names keyed on preference
// order.
//
// See Also: https://web.mit.edu/kerberos/krb5-latest/doc/admin/conf_files/krb5_conf.html#realms.
func (c *Config) GetKpasswdServers(realm string, tcp bool) (int, map[int]string, error) {
	var (
		explicit []string
		admin    []string
	)

	for _, r := range c.Realms {
		if r.Realm != realm {
			continue
		}

		if r.kpasswdFromAdmin {
			admin = r.KPasswdServer
		} else {
			explicit = r.KPasswdServer
		}

		if len(admin) == 0 {
			for _, a := range r.AdminServer {
				if host, _, err := splitHostPort(a); err == nil && host != "" {
					admin = append(admin, net.JoinHostPort(host, strconv.Itoa(portKpasswd)))
				}
			}
		}

		break
	}

	proto := protoUDP
	if tcp {
		proto = protoTCP
	}

	// MIT krb5 looks for kpasswd servers in the configuration and then in DNS, and only where neither lists any does
	// it use the admin servers, again from the configuration and then from DNS, with the kpasswd port in place of
	// theirs.
	if len(explicit) > 0 {
		return len(explicit), randServOrder(explicit), nil
	}

	if c.LibDefaults.DNSLookupKDC {
		// RFC2782 §9 (SHOULD / PARTIAL): the records are looked up and ordered as for a KDC. When the only target is
		// "." the administration servers are still tried, where the search should end.
		if n, servers := srvServers(svcKerberosPassword, proto, realm, 0); n > 0 {
			return n, servers, nil
		}
	}

	if len(admin) > 0 {
		return len(admin), randServOrder(admin), nil
	}

	if c.LibDefaults.DNSLookupKDC {
		if n, servers := srvServers(svcKerberosAdmin, proto, realm, portKpasswd); n > 0 {
			return n, servers, nil
		}
	}

	return 0, make(map[int]string), fmt.Errorf("no kpasswd or kadmin servers found for realm %s", realm)
}

func srvServers(service, proto, realm string, port int) (int, map[int]string) {
	servers := make(map[int]string)

	n, addrs, err := dns.OrderedSRV(service, proto, realm)
	if err != nil || len(addrs) == 0 {
		return 0, servers
	}

	for k, v := range addrs {
		p := int(v.Port)
		if port != 0 {
			p = port
		}

		servers[k] = net.JoinHostPort(strings.TrimRight(v.Target, "."), strconv.Itoa(p))
	}

	return n, servers
}

// ASVS v5.0.0-15.4.1 (L3 / FULL): it works on a copy, since clients can share the configuration.
func randServOrder(ks []string) map[int]string {
	ks = append([]string(nil), ks...)

	kdcs := make(map[int]string)
	count := len(ks)
	i := 1

	if count > 1 {
		l := len(ks)
		for l > 0 {
			ri := rand.IntN(l) //nolint:gosec // G404: this only spreads the load over the KDCs.

			kdcs[i] = ks[ri]
			if l > 1 {
				// Remove the entry from the source slice by swapping with the last entry and truncating.
				ks[len(ks)-1], ks[ri] = ks[ri], ks[len(ks)-1]
				ks = ks[:len(ks)-1]
				l = len(ks)
			} else {
				l = 0
			}

			i++
		}
	} else {
		kdcs[i] = ks[0]
	}

	return kdcs
}
