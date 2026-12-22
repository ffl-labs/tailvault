// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package human

import (
	"encoding/hex"
	"strings"
)

// knownAuthenticators maps well-known FIDO AAGUIDs to a display model. It is a
// convenience for the passkey list only (never used for policy): software and
// virtual authenticators report the all-zero AAGUID and show as "Unknown".
// Source: the community passkey-authenticator-aaguids list / FIDO MDS.
var knownAuthenticators = map[string]string{
	"ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4": "Google Password Manager",
	"adce0002-35bc-c60a-648b-0b25f1f05503": "Chrome on Mac",
	"08987058-cadc-4b81-b6e1-30de50dcbe96": "Windows Hello",
	"9ddd1817-af5a-4672-a2b9-3e3dd95000a9": "Windows Hello (hardware)",
	"6028b017-b1d4-4c02-b4b3-afcdafc96bb2": "Windows Hello (software)",
	"fbfc3007-154e-4ecc-8c0b-6e020557d7bd": "iCloud Keychain",
	"dd4ec289-e01d-41c9-bb89-70fa845d4bf2": "iCloud Keychain (managed)",
	"fa2b99dc-9e39-4257-8f92-4a30d23c4118": "YubiKey 5 Series (NFC)",
	"2fc0579f-8113-47ea-b116-bb5a8db9202a": "YubiKey 5 Series (NFC)",
	"cb69481e-8ff7-4039-93ec-0a2729a154a8": "YubiKey 5 Series",
	"ee882879-721c-4913-9775-3dfcce97072a": "YubiKey 5 Series",
	"d8522d9f-575b-4866-88a9-ba99fa02f35b": "YubiKey Bio Series",
	"bada5566-a7aa-401f-bd96-45619a55120d": "1Password",
	"531126d6-e717-415c-9320-3d9aa6981239": "Dashlane",
	"0ea242b4-43c4-4a1b-8b17-dd6d0b6baec6": "Keeper",
	"b84e4048-15dc-4dd0-8640-f4f60813c8af": "NordPass",
	"53414d53-554e-4700-0000-000000000000": "Samsung Pass",
}

// aaguidString formats a 16-byte AAGUID as a UUID; "" for none or all zero.
func aaguidString(b []byte) string {
	if len(b) != 16 {
		return ""
	}
	zero := true
	for _, x := range b {
		if x != 0 {
			zero = false
		}
	}
	if zero {
		return ""
	}
	h := hex.EncodeToString(b)
	return strings.Join([]string{h[0:8], h[8:12], h[12:16], h[16:20], h[20:32]}, "-")
}

// aaguidModel is the authenticator model name when the AAGUID is known.
func aaguidModel(b []byte) string {
	return knownAuthenticators[aaguidString(b)]
}
