package main

import (
	"crypto/x509"
	"encoding/asn1"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/crypto/cryptobyte"
	der "golang.org/x/crypto/cryptobyte/asn1"
)

var (
	subjectAltNameOID = asn1.ObjectIdentifier{2, 5, 29, 17}
	pivUPNOID         = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 20, 2, 3}
	pivAuthPolicy, _  = x509.ParseOID("2.16.840.1.101.3.2.1.3.13")
	dodPIVLogin       = regexp.MustCompile(`^([0-9]{16})@(?i:mil)$`)
	cnDoDIDSuffix     = regexp.MustCompile(`\.([0-9]{10})$`)
)

type cacIdentity struct {
	pivID      string
	commonName string
}

// The full PIV authentication identifier includes the ten-digit EDIPI and six affiliation digits.
func identityFromCAC(cert *x509.Certificate) (cacIdentity, bool) {
	name := cert.Subject.CommonName
	if cert.IsCA || strings.TrimSpace(name) == "" || !slices.ContainsFunc(cert.Policies, pivAuthPolicy.Equal) {
		return cacIdentity{}, false
	}
	for _, extension := range cert.Extensions {
		if extension.Id.Equal(subjectAltNameOID) {
			pivID := pivIDFromSAN(extension.Value)
			if pivID == "" {
				return cacIdentity{}, false
			}
			if suffix := cnDoDIDSuffix.FindStringSubmatch(name); suffix != nil && !strings.HasPrefix(pivID, suffix[1]) {
				return cacIdentity{}, false
			}
			return cacIdentity{pivID: pivID, commonName: name}, true
		}
	}
	return cacIdentity{}, false
}

// GeneralNames holds several kinds of identifiers. Only the typed UPN otherName
// in the verified leaf identifies a NAVFIT account.
func pivIDFromSAN(encoded cryptobyte.String) string {
	var names cryptobyte.String
	if !encoded.ReadASN1(&names, der.SEQUENCE) || !encoded.Empty() {
		return ""
	}
	otherName := der.Tag(0).ContextSpecific().Constructed()
	var id string
	for !names.Empty() {
		var name cryptobyte.String
		var tag der.Tag
		if !names.ReadAnyASN1(&name, &tag) {
			return ""
		}
		if tag != otherName {
			continue
		}
		var oid asn1.ObjectIdentifier
		var value, upn cryptobyte.String
		if !name.ReadASN1ObjectIdentifier(&oid) || !name.ReadASN1(&value, otherName) || !name.Empty() {
			return ""
		}
		if !oid.Equal(pivUPNOID) {
			continue
		}
		if id != "" || !value.ReadASN1(&upn, der.UTF8String) || !value.Empty() {
			return ""
		}
		parts := dodPIVLogin.FindStringSubmatch(string(upn))
		if parts == nil {
			return ""
		}
		id = parts[1]
	}
	return id
}
