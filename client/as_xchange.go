// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"github.com/go-krb5/krb5/crypto"
	"github.com/go-krb5/krb5/crypto/etype"
	"github.com/go-krb5/krb5/iana/errorcode"
	"github.com/go-krb5/krb5/iana/keyusage"
	"github.com/go-krb5/krb5/iana/nametype"
	"github.com/go-krb5/krb5/iana/patype"
	"github.com/go-krb5/krb5/krberror"
	"github.com/go-krb5/krb5/messages"
	"github.com/go-krb5/krb5/types"
)

// ASExchange performs an AS exchange for the client to retrieve a TGT.
func (cl *Client) ASExchange(realm string, ASReq messages.ASReq, referral int) (messages.ASRep, error) {
	if ok, err := cl.IsConfigured(); !ok {
		return messages.ASRep{}, krberror.Errorf(err, krberror.ConfigError, "AS Exchange cannot be performed")
	}

	// Set PAData if required.
	err := setPAData(cl, nil, &ASReq)
	if err != nil {
		return messages.ASRep{}, krberror.Errorf(err, krberror.KRBMsgError, "AS Exchange Error: issue with setting PAData on AS_REQ")
	}

	b, err := ASReq.Marshal()
	if err != nil {
		return messages.ASRep{}, krberror.Errorf(err, krberror.EncodingError, "AS Exchange Error: failed marshaling AS_REQ")
	}

	var ASRep messages.ASRep

	rb, err := cl.sendToKDC(b, realm)
	if err != nil {
		if e, ok := err.(messages.KRBError); ok {
			switch e.ErrorCode {
			case errorcode.KDC_ERR_PREAUTH_REQUIRED, errorcode.KDC_ERR_PREAUTH_FAILED:
				// From now on assume this client will need to do this pre-auth and set the PAData.
				cl.settings.assumePreAuthentication.Store(true)

				err = setPAData(cl, &e, &ASReq)
				if err != nil {
					return messages.ASRep{}, krberror.Errorf(err, krberror.KRBMsgError, "AS Exchange Error: failed setting AS_REQ PAData for pre-authentication required")
				}

				b, err := ASReq.Marshal()
				if err != nil {
					return messages.ASRep{}, krberror.Errorf(err, krberror.EncodingError, "AS Exchange Error: failed marshaling AS_REQ with PAData")
				}

				rb, err = cl.sendToKDC(b, realm)
				if err != nil {
					if _, ok := err.(messages.KRBError); ok {
						return messages.ASRep{}, krberror.Errorf(err, krberror.KDCError, "AS Exchange Error: kerberos error response from KDC")
					}

					return messages.ASRep{}, krberror.Errorf(err, krberror.NetworkingError, "AS Exchange Error: failed sending AS_REQ to KDC")
				}
			// DEFAULT MISS ASVS v5.0.0-1.3.6, v5.0.0-13.2.4: A location from untrusted data should be checked against
			// an allowlist. The realm of this unauthenticated error decides which KDC is contacted next, and by default
			// DNS names it. The reply is still verified with the key of the client. Set dns_lookup_kdc = false to limit
			// it to realms in the configuration.
			case errorcode.KDC_ERR_WRONG_REALM:
				// Client referral https://tools.ietf.org/html/rfc6806.html#section-7
				//
				// ASVS v5.0.0-15.2.2: The number of referrals is limited.
				if referral > 5 {
					return messages.ASRep{}, krberror.Errorf(err, krberror.KRBMsgError, "maximum number of client referrals exceeded")
				}

				referral++

				return cl.ASExchange(e.CRealm, referralASReq(ASReq, e.CRealm), referral)
			default:
				return messages.ASRep{}, krberror.Errorf(err, krberror.KDCError, "AS Exchange Error: kerberos error response from KDC")
			}
		} else {
			return messages.ASRep{}, krberror.Errorf(err, krberror.NetworkingError, "AS Exchange Error: failed sending AS_REQ to KDC")
		}
	}

	err = ASRep.Unmarshal(rb)
	if err != nil {
		return messages.ASRep{}, krberror.Errorf(err, krberror.EncodingError, "AS Exchange Error: failed to process the AS_REP")
	}

	// ASVS v5.0.0-9.1.1, v5.0.0-12.3.5: The reply is only used once it has been decrypted with the key of the client,
	// which authenticates the KDC, and its contents match the request.
	if ok, err := ASRep.Verify(cl.Config, cl.Credentials, ASReq); !ok {
		return messages.ASRep{}, krberror.Errorf(err, krberror.KRBMsgError, "AS Exchange Error: AS_REP is not valid or client password/keytab incorrect")
	}

	cl.settings.preAuthPAData.store(cl.Credentials.CName(), cl.Credentials.Domain(), ASRep.PAData)

	return ASRep, nil
}

// referralASReq returns the AS-REQ reissued against the realm a KDC referred the client to.
func referralASReq(req messages.ASReq, realm string) messages.ASReq {
	req.ReqBody.Realm = realm
	req.PAData = types.PADataSequence{}

	if len(req.ReqBody.SName.NameString) > 0 && req.ReqBody.SName.NameString[0] == "krbtgt" {
		req.ReqBody.SName = types.PrincipalName{
			NameType:   nametype.KRB_NT_SRV_INST,
			NameString: []string{"krbtgt", realm},
		}
	}

	return req
}

// setPAData adds pre-authentication data to the AS_REQ.
//
// The data is rebuilt rather than appended to. ASExchange calls this once before sending and again on the same
// request after a KDC_ERR_PREAUTH_REQUIRED, so appending sent the KDC two copies of everything.
//
// MISS ASVS v5.0.0-6.3.1: Brute force of passwords should be prevented. The encrypted timestamp is sent without the
// armor of RFC 6113, which is not implemented, so that whoever records it can try passwords offline.
func setPAData(cl *Client, krberr *messages.KRBError, req *messages.ASReq) error {
	var kept types.PADataSequence

	for _, pa := range req.PAData {
		if pa.PADataType != patype.PA_REQ_ENC_PA_REP && pa.PADataType != patype.PA_ENC_TIMESTAMP {
			kept = append(kept, pa)
		}
	}

	req.PAData = kept

	if !cl.settings.DisablePAFXFAST() {
		req.PAData = append(req.PAData, types.PAData{PADataType: patype.PA_REQ_ENC_PA_REP})
	}

	if cl.settings.AssumePreAuthentication() {
		var (
			et   etype.EType
			err  error
			key  types.EncryptionKey
			kvno int
		)

		if krberr == nil {
			etn := cl.settings.preAuthEType.Load()
			if etn == 0 {
				etn = int32(cl.Config.LibDefaults.PreferredPreauthTypes[0])
			}

			et, err = crypto.GetEType(etn)
			if err != nil {
				return krberror.Errorf(err, krberror.EncryptingError, "error getting etype for pre-auth encryption")
			}

			key, kvno, err = cl.Key(et, 0, nil)
			if err != nil {
				return krberror.Errorf(err, krberror.EncryptingError, "error getting key from credentials")
			}
		} else {
			et, err = preAuthEType(krberr)
			if err != nil {
				return krberror.Errorf(err, krberror.EncryptingError, "error getting etype for pre-auth encryption")
			}

			cl.settings.preAuthEType.Store(et.GetETypeID())

			key, kvno, err = cl.Key(et, 0, krberr)
			if err != nil {
				return krberror.Errorf(err, krberror.EncryptingError, "error getting key from credentials")
			}
		}

		// ASVS v5.0.0-6.8.3: The proof of the password has a time, so that it cannot be replayed later.
		paTSb, err := types.GetPAEncTSEncAsnMarshalled()
		if err != nil {
			return krberror.Errorf(err, krberror.KRBMsgError, "error creating PAEncTSEnc for Pre-Authentication")
		}

		paEncTS, err := crypto.GetEncryptedData(paTSb, key, keyusage.AS_REQ_PA_ENC_TIMESTAMP, kvno)
		if err != nil {
			return krberror.Errorf(err, krberror.EncryptingError, "error encrypting pre-authentication timestamp")
		}

		pb, err := paEncTS.Marshal()
		if err != nil {
			return krberror.Errorf(err, krberror.EncodingError, "error marshaling the PAEncTSEnc encrypted data")
		}

		pa := types.PAData{
			PADataType:  patype.PA_ENC_TIMESTAMP,
			PADataValue: pb,
		}

		req.PAData = append(req.PAData, pa)
	}

	return nil
}

// preAuthEType establishes what encryption type to use for pre-authentication from the KRBError returned from the KDC.
func preAuthEType(krberr *messages.KRBError) (etype.EType, error) {
	var pas types.PADataSequence

	if err := pas.Unmarshal(krberr.EData); err != nil {
		return nil, krberror.Errorf(err, krberror.EncodingError, "error unmarshalling KRBError data")
	}

	// RFC 4120 5.2.7.5 covers the preference order of ETYPE-INFO2 and ETYPE-INFO.
	var preferred, fallback []int32

	for _, pa := range pas {
		switch pa.PADataType {
		case patype.PA_ETYPE_INFO2:
			info, err := pa.GetETypeInfo2()
			if err != nil {
				return nil, krberror.Errorf(err, krberror.EncodingError, "error unmarshalling ETYPE-INFO2 data")
			}

			for _, e := range info {
				preferred = append(preferred, e.EType)
			}
		case patype.PA_ETYPE_INFO:
			info, err := pa.GetETypeInfo()
			if err != nil {
				return nil, krberror.Errorf(err, krberror.EncodingError, "error unmarshalling ETYPE-INFO data")
			}

			for _, e := range info {
				fallback = append(fallback, e.EType)
			}
		}
	}

	candidates := make([]int32, 0, len(preferred)+len(fallback))
	candidates = append(candidates, preferred...)
	candidates = append(candidates, fallback...)

	for _, id := range candidates {
		// ASVS v5.0.0-9.1.2: Only an encryption type that is registered is used.
		//
		// MISS ASVS v5.0.0-9.1.2: The allowlist should be for the context. The type comes from an unauthenticated
		// error, and is not checked against the types the client is configured with, so a weaker registered one can be
		// chosen by whoever can forge the error. Use crypto.DeleteEType to rule types out.
		if et, err := crypto.GetEType(id); err == nil {
			return et, nil
		}
	}

	return nil, krberror.NewErrorf(krberror.EncryptingError,
		"no encryption type offered by the KDC for pre-authentication is supported: %v", candidates)
}
