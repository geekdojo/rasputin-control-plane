package outside

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/geekdojo/rasputin-control-plane/secret"
)

// The request refusals (ERR-MESSAGE; plan part 3).
const (
	sentenceEntityID      = "An entity ID is the device's full URI, such as https://fw.example/saml."
	sentenceEntityTaken   = "Another app or device already uses that entity ID."
	sentenceEntityChange  = "An entity ID can't be changed. Remove the device and add it again."
	sentenceKindChange    = "An app's kind and protocol can't be changed. Remove it and add it again."
	sentenceName          = "A name is 1 to 64 characters."
	sentenceNoAddress     = "Add at least one address."
	sentenceTooMany       = "Too many addresses: at most 20."
	sentenceDeviceSAML    = "A network device signs in over SAML."
	sentenceSAMLGroups    = "An app that signs in over SAML gets a role, not group names."
	sentenceSecret        = "A client secret is 16 to 256 letters, digits or symbols."
	sentenceSwitchSecret  = "Switching to a client secret needs the secret. Type or generate one."
	sentenceChoice        = "Choose a server or a network device, OIDC or SAML, a role or group names, and PKCE or a client secret."
	sentenceRoleAttribute = "A role attribute's name is 1 to 128 letters, digits or the symbols . _ : / -."
	sentenceUnknown       = "There's no outside app or device with this id."
	sentenceUnreadableRow = "Rasputin can't read this app's settings, so it can't be changed. Remove it and add it again."
)

// ErrStoreUnavailable is a confidential add or edit while the cluster's
// secret store is not ready.
var ErrStoreUnavailable = errors.New("outside: the secret store is not available")

// ErrCheckUnavailable is a check whose store read failed.
var ErrCheckUnavailable = errors.New("outside: the outside apps could not be read")

// The bounds.
const (
	maxName      = 64
	maxEntityID  = 1024
	maxAddresses = 20
	minSecret    = 16
	maxSecret    = 256
)

// Input is an add or an edit as the route parsed it. Secret is an OIDC
// client's secret; on an edit, empty keeps the stored one. The check owns
// it.
type Input struct {
	Kind, Protocol, Shape string
	Spec                  Spec
	Secret                secret.Value
}

// JobSpec is identity.clients.add's and .edit's spec. It never holds a
// secret: SecretHeld says one is held beside the job, and DropSecret that an
// edit to PKCE deletes the stored one.
type JobSpec struct {
	ID         string `json:"id,omitempty"`
	Kind       string `json:"kind"`
	Protocol   string `json:"protocol"`
	Shape      string `json:"shape"`
	Spec       Spec   `json:"spec"`
	SecretHeld bool   `json:"secretHeld,omitempty"`
	DropSecret bool   `json:"dropSecret,omitempty"`
}

// RemoveSpec is identity.clients.remove's spec.
type RemoveSpec struct {
	ID string `json:"id"`
}

// Payload is a checked add or edit: its job's spec and the secret held
// beside it (empty for none). Destroy destroys the secret.
type Payload struct {
	Spec JobSpec
	held secret.Value
}

// Destroy destroys the held secret.
func (p *Payload) Destroy() { p.held.Destroy() }

func invalid(sentence string) *Refusal { return &Refusal{Code: CodeInvalid, Sentence: sentence} }

// roleAttribute is a SAML role attribute's name.
var roleAttribute = regexp.MustCompile(`^[A-Za-z0-9_.:/-]{1,128}$`)

// checkFields checks everything but uniqueness, the stored row and the
// secret's presence, and returns the spec they make.
func checkFields(in Input) (JobSpec, *Refusal) {
	switch {
	case (in.Kind != KindServer && in.Kind != KindDevice) || (in.Protocol != ProtocolOIDC && in.Protocol != ProtocolSAML):
		return JobSpec{}, invalid(sentenceChoice)
	case in.Kind == KindDevice && in.Protocol != ProtocolSAML:
		return JobSpec{}, invalid(sentenceDeviceSAML)
	case in.Protocol == ProtocolSAML && in.Shape == ShapeGroups:
		return JobSpec{}, invalid(sentenceSAMLGroups)
	}
	shape := in.Shape
	if shape == "" {
		shape = ShapeRole
	}
	if shape != ShapeRole && shape != ShapeGroups {
		return JobSpec{}, invalid(sentenceChoice)
	}
	s := in.Spec
	if n := utf8.RuneCountInString(s.Name); n < 1 || n > maxName || !utf8.ValidString(s.Name) || strings.IndexFunc(s.Name, func(r rune) bool { return !unicode.IsPrint(r) }) >= 0 {
		return JobSpec{}, invalid(sentenceName)
	}
	var addrs []string
	var field Field
	decl := Declared{}
	switch in.Protocol {
	case ProtocolSAML:
		if !validEntityID(s.EntityID) {
			return JobSpec{}, invalid(sentenceEntityID)
		}
		if s.RoleAttribute != "" && !roleAttribute.MatchString(s.RoleAttribute) {
			return JobSpec{}, invalid(sentenceRoleAttribute)
		}
		addrs, field = s.ACS, FieldACS
		s = Spec{Name: s.Name, EntityID: s.EntityID, ACS: s.ACS, RoleAttribute: s.RoleAttribute}
	case ProtocolOIDC:
		if s.Client != ClientPublic && s.Client != ClientSecret {
			return JobSpec{}, invalid(sentenceChoice)
		}
		if s.Scheme != "" {
			if r := CheckScheme(s.Scheme); r != nil {
				return JobSpec{}, r
			}
		}
		decl = Declared{Loopback: s.Loopback, Scheme: s.Scheme}
		addrs, field = s.RedirectURIs, FieldRedirect
		s = Spec{Name: s.Name, Client: s.Client, RedirectURIs: s.RedirectURIs, PostLogoutURIs: s.PostLogoutURIs,
			Loopback: s.Loopback, Scheme: s.Scheme}
	}
	switch {
	case len(addrs) == 0:
		return JobSpec{}, &Refusal{Code: CodeInvalidAddress, Field: field, Sentence: sentenceNoAddress}
	case len(addrs) > maxAddresses:
		return JobSpec{}, &Refusal{Code: CodeInvalidAddress, Field: field, Sentence: sentenceTooMany}
	case len(s.PostLogoutURIs) > maxAddresses:
		return JobSpec{}, &Refusal{Code: CodeInvalidAddress, Field: FieldPostLogout, Sentence: sentenceTooMany}
	}
	for _, a := range addrs {
		if r := CheckAddress(field, a, decl); r != nil {
			return JobSpec{}, r
		}
	}
	for _, a := range s.PostLogoutURIs {
		if r := CheckAddress(FieldPostLogout, a, decl); r != nil {
			return JobSpec{}, r
		}
	}
	return JobSpec{Kind: in.Kind, Protocol: in.Protocol, Shape: shape, Spec: s}, nil
}

// validEntityID is an absolute URI holding a ':', at most 1024 characters,
// with no whitespace.
func validEntityID(s string) bool {
	if len(s) == 0 || len(s) > maxEntityID || !strings.Contains(s, ":") || strings.IndexFunc(s, unicode.IsSpace) >= 0 {
		return false
	}
	u, err := url.Parse(s)
	return err == nil && u.Scheme != ""
}

// validSecret is 16 to 256 printable ASCII characters other than a space.
func validSecret(v secret.Value) bool {
	b := v.Reveal()
	if len(b) < minSecret || len(b) > maxSecret {
		return false
	}
	for _, c := range b {
		if c < 0x21 || c > 0x7e {
			return false
		}
	}
	return true
}

// storeReady refuses a confidential change while the secret store is down.
func (s *Service) storeReady(ctx context.Context) error {
	if err := s.d.StoreReady(ctx); err != nil {
		return fmt.Errorf("%w: %w", ErrStoreUnavailable, err)
	}
	return nil
}

// CheckAdd decides an add. Allowed, it returns the payload, which then owns
// the input's secret; refused, it destroys the secret. A refusal is a
// *Refusal; a store read that fails is ErrCheckUnavailable; a confidential
// add with the secret store down is ErrStoreUnavailable.
func (s *Service) CheckAdd(ctx context.Context, in Input) (*Payload, error) {
	spec, ref := checkFields(in)
	if ref != nil {
		in.Secret.Destroy()
		return nil, ref
	}
	if spec.Protocol == ProtocolSAML {
		taken, err := s.d.Store.ClientIDTaken(ctx, spec.Spec.EntityID)
		switch {
		case err != nil:
			in.Secret.Destroy()
			return nil, fmt.Errorf("%w: %w", ErrCheckUnavailable, err)
		case taken:
			in.Secret.Destroy()
			return nil, invalid(sentenceEntityTaken)
		}
	}
	if spec.Spec.Client != ClientSecret {
		in.Secret.Destroy()
		return &Payload{Spec: spec}, nil
	}
	if !validSecret(in.Secret) {
		in.Secret.Destroy()
		return nil, invalid(sentenceSecret)
	}
	if err := s.storeReady(ctx); err != nil {
		in.Secret.Destroy()
		return nil, err
	}
	spec.SecretHeld = true
	return &Payload{Spec: spec, held: in.Secret}, nil
}

// CheckEdit decides an edit of outside app id: an unknown id is *Refusal
// client_not_found, an unreadable row, a kind or protocol change, or an
// entity ID change is refused, and then as CheckAdd. With no secret the
// stored one is kept; a change from PKCE to a secret needs one; a change
// from a secret to PKCE marks the stored one for deletion.
func (s *Service) CheckEdit(ctx context.Context, id string, in Input) (*Payload, error) {
	pl, err := s.checkEdit(ctx, id, in)
	if err != nil {
		in.Secret.Destroy()
	}
	return pl, err
}

func (s *Service) checkEdit(ctx context.Context, id string, in Input) (*Payload, error) {
	row, err := s.row(ctx, id)
	if err != nil {
		return nil, err
	}
	a, fault := classify(row)
	if fault != "" {
		return nil, invalid(sentenceUnreadableRow)
	}
	if in.Kind != row.Kind || in.Protocol != row.Protocol {
		return nil, invalid(sentenceKindChange)
	}
	if row.Protocol == ProtocolSAML && in.Spec.EntityID != row.ClientID {
		return nil, invalid(sentenceEntityChange)
	}
	spec, ref := checkFields(in)
	if ref != nil {
		return nil, ref
	}
	spec.ID = row.ID()
	if spec.Protocol != ProtocolOIDC {
		return &Payload{Spec: spec}, nil
	}
	switch {
	case spec.Spec.Client == ClientPublic:
		spec.DropSecret = row.SecretSet || a.confidential()
		return &Payload{Spec: spec}, nil
	case in.Secret.Len() == 0 && !row.SecretSet:
		return nil, invalid(sentenceSwitchSecret)
	case in.Secret.Len() == 0:
		return &Payload{Spec: spec}, nil
	case !validSecret(in.Secret):
		return nil, invalid(sentenceSecret)
	}
	if err := s.storeReady(ctx); err != nil {
		return nil, err
	}
	spec.SecretHeld = true
	return &Payload{Spec: spec, held: in.Secret}, nil
}

// CheckRemove decides a remove of outside app id: an unknown id is
// *Refusal client_not_found. An unreadable row can be removed.
func (s *Service) CheckRemove(ctx context.Context, id string) (RemoveSpec, error) {
	row, err := s.row(ctx, id)
	if err != nil {
		return RemoveSpec{}, err
	}
	return RemoveSpec{ID: row.ID()}, nil
}

// row is outside app id's row: client_not_found for an id that names none.
func (s *Service) row(ctx context.Context, id string) (Row, error) {
	seq, ok := SeqOf(id)
	if !ok {
		return Row{}, &Refusal{Code: CodeNotFound, Sentence: sentenceUnknown}
	}
	row, err := s.d.Store.Get(ctx, seq)
	switch {
	case errors.Is(err, ErrNotFound):
		return Row{}, &Refusal{Code: CodeNotFound, Sentence: sentenceUnknown}
	case err != nil:
		return Row{}, fmt.Errorf("%w: %w", ErrCheckUnavailable, err)
	}
	return row, nil
}
