package ownerclaim

import (
	"errors"
	"strings"
)

// Spec is what differs between the products that take part in the owner
// claim: the rest of the protocol is the same for all of them. A node and
// the app that claims it must use the same Spec; a code made for one Spec
// is refused by every other.
type Spec struct {
	// Product names the claimed appliance in every key, MAC and message
	// (lower case: "easydns"). The labels the keys are derived with are
	// built from it.
	Product string
	// CodePrefix starts every owner code of the product and ends with a
	// colon ("edns-owner1:").
	CodePrefix string
	// Name is the product's display name, used in the error texts
	// ("EasyDNS").
	Name string
	// PathHello and PathClaim are the node's public claim endpoints (the
	// proof is the authentication).
	PathHello, PathClaim string
	// NoCodeHint is added to the "no open owner code" text: where on the
	// node a code is made (for example " (first-run setup or Integrations
	// → Owner)"). It may be empty.
	NoCodeHint string
}

// The products that are claimed. Their endpoints are mounted by each
// product's API the same way: /api/v1/owner/claim/hello and
// /api/v1/owner/claim.
var (
	// EasyDNS is the EasyDNS node, claimed by an EasyOpen5GS core.
	EasyDNS = Spec{
		Product:    "easydns",
		CodePrefix: "edns-owner1:",
		Name:       "EasyDNS",
		PathHello:  "/api/v1/owner/claim/hello",
		PathClaim:  "/api/v1/owner/claim",
		NoCodeHint: " (first-run setup or Integrations → Owner)",
	}
	// EasyOpen5GS is an EasyOpen5GS node, claimed by EasyManager.
	EasyOpen5GS = Spec{
		Product:    "easyopen5gs",
		CodePrefix: "eo5gs-owner1:",
		Name:       "EasyOpen5GS",
		PathHello:  "/api/v1/owner/claim/hello",
		PathClaim:  "/api/v1/owner/claim",
	}
	// EasyIMS is an EasyIMS node, claimed by EasyManager.
	EasyIMS = Spec{
		Product:    "easyims",
		CodePrefix: "eims-owner1:",
		Name:       "EasyIMS",
		PathHello:  "/api/v1/owner/claim/hello",
		PathClaim:  "/api/v1/owner/claim",
	}
)

// Specs lists the built-in specs. An Offer that was decoded from storage
// finds its spec here by its Product (Spec.Bind sets it explicitly).
var Specs = []Spec{EasyDNS, EasyOpen5GS, EasyIMS}

// Validate reports a Spec that cannot make a code or a message.
func (s Spec) Validate() error {
	switch {
	case s.Product == "" || s.Product != strings.ToLower(s.Product) || strings.ContainsAny(s.Product, "| \n"):
		return errors.New("an owner claim spec needs a lower-case product name")
	case !strings.HasSuffix(s.CodePrefix, ":") || strings.ContainsAny(s.CodePrefix, " \n"):
		return errors.New("an owner claim spec's code prefix ends with a colon")
	case s.Name == "":
		return errors.New("an owner claim spec needs a display name")
	case !strings.HasPrefix(s.PathHello, "/") || !strings.HasPrefix(s.PathClaim, "/"):
		return errors.New("an owner claim spec's endpoints are absolute paths")
	}
	return nil
}

// formatErr is ErrCodeFormat worded for the product.
func (s Spec) formatErr() error {
	return &formatError{"not an " + s.Name + " owner code (it starts with " + s.CodePrefix + "; paste all of it)"}
}

// Err words one of the package's errors for the product (the text names
// it); the other errors need no product and come back unchanged. The
// result matches the original with errors.Is.
func (s Spec) Err(e *Error) *Error {
	var msg string
	switch e.Code {
	case ErrNoCode.Code:
		msg = "this " + s.Name + " node has no open owner code: make one on the node" + s.NoCodeHint
	case ErrExpired.Code:
		msg = "the owner code has expired: make a new one on the " + s.Name + " node"
	case ErrBurnt.Code:
		msg = "the owner code was revoked or burnt after too many wrong attempts: make a new one on the " + s.Name + " node"
	case ErrStale.Code:
		msg = "the message's time is too far from the " + s.Name + " node's clock (check NTP on both sides)"
	default:
		return e
	}
	return &Error{Code: e.Code, Status: e.Status, Msg: msg}
}
