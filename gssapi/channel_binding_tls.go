// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package gssapi

import (
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"hash"
)

// NewChannelBindingTLSServerEndPoint returns the tls-server-end-point channel binding of RFC 5929 Section 4 for the
// server certificate provided. This is the binding type Microsoft's Extended Protection for Authentication uses and
// it applies to both TLS 1.2 and TLS 1.3.
//
// The hash is selected from the certificate's own signature algorithm per RFC 5929 Section 4.1. Certificates whose
// signature algorithm uses no single hash function, such as Ed25519, produce ErrChannelBindingUndefined.
//
// ASVS v5.0.0-12.3.5 (L3 / SCOPE): with this, a token cannot be relayed to a server with another certificate. The
// client has to send it, and the server has to give it to service.RequireChannelBinding.
func NewChannelBindingTLSServerEndPoint(cert *x509.Certificate) (*ChannelBinding, error) {
	if cert == nil {
		return nil, errors.New("no certificate provided")
	}

	h, err := tlsServerEndPointHash(cert.SignatureAlgorithm)
	if err != nil {
		return nil, err
	}

	// RFC5929 §4.1 (INFO / FULL): the hash is over the certificate exactly as it was received.
	h.Write(cert.Raw)

	return newChannelBindingApplicationData(ChannelBindingTypeTLSServerEndPoint, h.Sum(nil)), nil
}

// NewChannelBindingTLSServerEndPointFromState returns the tls-server-end-point channel binding derived from the
// leaf certificate the peer presented in the TLS connection state provided.
//
// This is for initiator (client) use only: on a client connection, PeerCertificates holds the chain the server
// presented, which is exactly what tls-server-end-point requires. On a server connection, PeerCertificates instead
// holds the client's chain (only present at all when mTLS is in use), so calling this from acceptor code either
// errors out or, worse, computes a binding over the wrong certificate that every legitimate client will then fail
// to match. Acceptor-side callers must instead derive the binding from their own configured server certificate,
// via NewChannelBindingTLSServerEndPoint, and pass the result to service.RequireChannelBinding.
func NewChannelBindingTLSServerEndPointFromState(cs *tls.ConnectionState) (*ChannelBinding, error) {
	if cs == nil {
		return nil, errors.New("no TLS connection state provided")
	}

	if len(cs.PeerCertificates) == 0 {
		return nil, errors.New("TLS connection state contains no peer certificates")
	}

	// RFC5929 §4.1 (INFO / FULL): the certificate of the server is the first one in the list.
	return NewChannelBindingTLSServerEndPoint(cs.PeerCertificates[0])
}

func tlsServerEndPointHash(alg x509.SignatureAlgorithm) (hash.Hash, error) {
	switch alg {
	// ASVS v5.0.0-11.4.1 (L1 / FULL): a certificate that is signed with MD5 or SHA-1 still has its binding made with
	// SHA-256.
	// ASVS v5.0.0-11.4.3 (L2 / FULL): the hash always has at least 256 bits.
	// RFC5929 §4.1 (INFO / FULL): SHA-256 is used instead of MD5 and SHA-1.
	case x509.MD5WithRSA, x509.SHA1WithRSA, x509.DSAWithSHA1, x509.ECDSAWithSHA1,
		x509.SHA256WithRSA, x509.DSAWithSHA256, x509.ECDSAWithSHA256, x509.SHA256WithRSAPSS:
		return sha256.New(), nil
	// RFC5929 §4.1 (INFO / FULL): any other hash function is the one of the signature.
	case x509.SHA384WithRSA, x509.ECDSAWithSHA384, x509.SHA384WithRSAPSS:
		return sha512.New384(), nil
	case x509.SHA512WithRSA, x509.ECDSAWithSHA512, x509.SHA512WithRSAPSS:
		return sha512.New(), nil
	// RFC5929 §4.1 (INFO / PARTIAL): the binding would be made with MD2, which Go does not have.
	case x509.MD2WithRSA:
		return nil, fmt.Errorf("%w: certificate signature algorithm %s uses a hash function Go does not implement", ErrChannelBindingUndefined, alg)
	// RFC5929 §4.1 (INFO / PARTIAL): a signature without a single hash function has no binding. A signature that
	// crypto/x509 does not know, such as one with SHA-224, has none either.
	default:
		// ASVS v5.0.0-16.5.3 (L2 / FULL): a binding that isn't defined is an error, rather than one that is left out.
		return nil, fmt.Errorf("%w: certificate signature algorithm %s does not use a single hash function", ErrChannelBindingUndefined, alg)
	}
}

func newChannelBindingApplicationData(cbType string, data []byte) *ChannelBinding {
	d := make([]byte, 0, len(cbType)+1+len(data))
	d = append(d, cbType...)
	d = append(d, ':')
	d = append(d, data...)

	// RFC5554 §5 (INFO / FULL): the bindings of an end point are application data, not network addresses.
	return &ChannelBinding{
		InitiatorAddrType: AddressTypeUnspecified,
		AcceptorAddrType:  AddressTypeUnspecified,
		ApplicationData:   d,
	}
}

// NewChannelBindingTLSExporter returns the tls-exporter channel binding of RFC 9266 for the TLS connection state
// provided.
//
// RFC 9266 requires either TLS 1.3 or the extended master secret extension of RFC 7627. Go enforces exactly that
// precondition in ExportKeyingMaterial, and also refuses when renegotiation is enabled, so its error is wrapped in
// ErrChannelBindingUndefined and returned unchanged.
//
// ASVS v5.0.0-12.3.5 (L3 / SCOPE): with this, a token cannot be relayed over another TLS connection. Both the client
// and the server have to use it.
// RFC9266 §3 (MUST / FULL): the type for TLS 1.3 is implemented.
func NewChannelBindingTLSExporter(cs *tls.ConnectionState) (*ChannelBinding, error) {
	if cs == nil {
		return nil, errors.New("no TLS connection state provided")
	}

	// RFC9266 §2 (INFO / FULL): crypto/tls returns an error for a connection without TLS 1.3 or the extended master
	// secret.
	// RFC9266 §4.2 (MUST / FULL): crypto/tls returns an error if renegotiation is enabled for the connection.
	b, err := cs.ExportKeyingMaterial(channelBindingExporterLabel, channelBindingExporterContext, channelBindingExporterLength)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrChannelBindingUndefined, err)
	}

	// RFC9266 §4 (MUST / FULL): the library only uses the value for the hash of the channel binding in the
	// authenticator.
	return newChannelBindingApplicationData(ChannelBindingTypeTLSExporter, b), nil
}

// NewChannelBindingTLSUnique returns the tls-unique channel binding of RFC 5929 Section 3 for the TLS connection
// state provided.
//
// Go does not populate TLSUnique for TLS 1.3 connections, nor for resumed connections without the extended master
// secret extension of RFC 7627, and this returns ErrChannelBindingUndefined in those cases. Prefer
// NewChannelBindingTLSExporter on TLS 1.3, or NewChannelBindingTLSServerEndPoint which works on both versions.
//
// ASVS v5.0.0-12.3.5 (L3 / SCOPE): with this, a token cannot be relayed over another TLS connection. Both the client
// and the server have to use it.
func NewChannelBindingTLSUnique(cs *tls.ConnectionState) (*ChannelBinding, error) {
	if cs == nil {
		return nil, errors.New("no TLS connection state provided")
	}

	// RFC9266 §1 (INFO / NONE): without the extended master secret this type is open to the triple handshake attack. It
	// is still made for a full TLS 1.2 handshake without it.
	if len(cs.TLSUnique) == 0 {
		return nil, fmt.Errorf("%w: tls-unique is not available for TLS 1.3 or for a resumed connection without extended master secret", ErrChannelBindingUndefined)
	}

	// RFC5929 §3.1 (INFO / FULL): crypto/tls gives the first Finished message of the latest handshake, which is that of
	// the server if the session was resumed.
	return newChannelBindingApplicationData(ChannelBindingTypeTLSUnique, cs.TLSUnique), nil
}
