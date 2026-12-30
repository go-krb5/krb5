// SPDX-FileCopyrightText: 2017 Jonathan Turner and the gokrb5 contributors
// SPDX-FileCopyrightText: 2025 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package msgtype

// KRB message type IDs.
//
// RFC4120 §7.5.7 (INFO / FULL): the message types are those of the RFC.
const (
	// KRB_AS_REQ: Request for initial authentication.
	KRB_AS_REQ = 10

	// KRB_AS_REP: Response to KRB_AS_REQ request.
	KRB_AS_REP = 11

	// KRB_TGS_REQ: Request for authentication based on TGT.
	KRB_TGS_REQ = 12

	// KRB_TGS_REP: Response to KRB_TGS_REQ request.
	KRB_TGS_REP = 13

	// KRB_AP_REQ: Application request to server.
	KRB_AP_REQ = 14

	// KRB_AP_REP: Response to KRB_AP_REQ_MUTUAL.
	KRB_AP_REP = 15

	// KRB_RESERVED16: Reserved for user-to-user krb_tgt_request.
	KRB_RESERVED16 = 16

	// KRB_RESERVED17: Reserved for user-to-user krb_tgt_reply.
	KRB_RESERVED17 = 17

	// KRB_SAFE: Safe (checksummed) application message.
	KRB_SAFE = 20

	// KRB_PRIV: Private (encrypted) application message.
	KRB_PRIV = 21

	// KRB_CRED: Private (encrypted) message to forward credentials.
	KRB_CRED = 22

	// KRB_ERROR: Error response.
	KRB_ERROR = 30
)
