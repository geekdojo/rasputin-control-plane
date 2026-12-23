package outside

import (
	"errors"
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/secret"
)

// TC-1032-08: exact addresses, each refusal with its exact sentence and its
// field; loopback http and a custom scheme only when declared; the scheme
// declaration itself checked against tileschema's deny list.
func TestCheckAddress_TC1032_08(t *testing.T) {
	const ret = "A return address"
	refused := map[string]string{
		"https://a/*":                            "Each address must be exact, so it can't hold a *.",
		"https://a/cb+x":                         ret + " can't hold a +.",
		"https://a/cb#f":                         ret + " can't have a # part.",
		"https://u:p@a/cb":                       ret + " can't hold a user name or password before the host.",
		"http://192.168.1.5/cb":                  ret + " must start with https:// (http:// only for this computer's own address, and only when you say the app signs in there).",
		"cb":                                     ret + " isn't a complete address.",
		"https://a/" + strings.Repeat("x", 2039): ret + " isn't a complete address.",
	}
	for raw, want := range refused {
		for _, decl := range []Declared{{}, {Loopback: true}} {
			r := CheckAddress(FieldRedirect, raw, decl)
			if r == nil || r.Sentence != want || r.Field != FieldRedirect || r.Code != CodeInvalidAddress {
				t.Errorf("%.40q %+v: %+v, want %q", raw, decl, r, want)
			}
		}
	}
	if len("https://a/"+strings.Repeat("x", 2039)) != 2049 {
		t.Fatal("the long address is not 2049 characters")
	}
	for _, f := range []Field{FieldPostLogout, FieldACS} {
		if r := CheckAddress(f, "https://a/cb#f", Declared{}); r == nil || r.Field != f || !strings.HasPrefix(r.Sentence, f.label()) {
			t.Errorf("field %s: %+v", f, r)
		}
	}
	for _, raw := range []string{"http://127.0.0.1:8080/cb", "http://[::1]/cb", "http://localhost/cb"} {
		if CheckAddress(FieldRedirect, raw, Declared{}) == nil {
			t.Errorf("%s passed with no loopback declared", raw)
		}
		if r := CheckAddress(FieldRedirect, raw, Declared{Loopback: true}); r != nil {
			t.Errorf("%s with loopback declared: %+v", raw, r)
		}
	}
	if CheckAddress(FieldRedirect, "myapp://cb", Declared{}) == nil || CheckAddress(FieldRedirect, "myapp://cb", Declared{Scheme: "other"}) == nil {
		t.Error("myapp://cb passed undeclared")
	}
	if r := CheckAddress(FieldRedirect, "myapp://cb", Declared{Scheme: "myapp"}); r != nil {
		t.Errorf("myapp://cb declared: %+v", r)
	}
	if r := CheckAddress(FieldRedirect, "https://pve.example/cb", Declared{}); r != nil {
		t.Errorf("an exact https address: %+v", r)
	}
	for _, s := range []string{"http", "https", "javascript", "data", "file", "MyApp", "a" + strings.Repeat("b", 32)} {
		r := CheckScheme(s)
		if r == nil || r.Sentence != "That scheme can't be declared: use the app's own custom scheme." {
			t.Errorf("CheckScheme(%q) = %+v", s, r)
		}
	}
	if r := CheckScheme("myapp"); r != nil {
		t.Errorf("CheckScheme(myapp) = %+v", r)
	}
}

func refusal(t *testing.T, err error, want string) {
	t.Helper()
	var r *Refusal
	if !errors.As(err, &r) || r.Sentence != want {
		t.Errorf("err %v, want %q", err, want)
	}
}

// TC-1032-09: the combination, bound and edit rules, each with its sentence.
func TestCheck_TC1032_09(t *testing.T) {
	r := newRig(t)
	ctx := t.Context()
	add := func(in Input) error { _, err := r.svc.CheckAdd(ctx, in); return err }

	dev := samlInput(true)
	dev.Protocol = ProtocolOIDC
	refusal(t, add(dev), "A network device signs in over SAML.")
	groups := samlInput(false)
	groups.Shape = ShapeGroups
	refusal(t, add(groups), "An app that signs in over SAML gets a role, not group names.")
	const secretSentence = "A client secret is 16 to 256 letters, digits or symbols."
	refusal(t, add(oidcInput(ClientSecret, "")), secretSentence)
	refusal(t, add(oidcInput(ClientSecret, strings.Repeat("a", 15))), secretSentence)
	refusal(t, add(oidcInput(ClientSecret, strings.Repeat("a", 257))), secretSentence)
	refusal(t, add(oidcInput(ClientSecret, strings.Repeat("a", 15)+"\x01")), secretSentence)
	for _, n := range []int{16, 256} {
		if err := add(oidcInput(ClientSecret, strings.Repeat("a", n))); err != nil {
			t.Errorf("a %d-character secret: %v", n, err)
		}
	}
	const entitySentence = "An entity ID is the device's full URI, such as https://fw.example/saml."
	for _, id := range []string{"fw", "https://" + strings.Repeat("a", 1020), "https://fw.example/sa ml"} {
		in := samlInput(true)
		in.Spec.EntityID = id
		refusal(t, add(in), entitySentence)
	}
	r.rawRow(t, "https://fw.example/saml", KindDevice, ProtocolSAML, ShapeRole, StateReady,
		`{"name":"Firebox","entityId":"https://fw.example/saml","acs":["https://fw.example/acs"]}`)
	refusal(t, add(samlInput(true)), "Another app or device already uses that entity ID.")
	for _, name := range []string{"", strings.Repeat("n", 65)} {
		in := oidcInput(ClientPublic, "")
		in.Spec.Name = name
		refusal(t, add(in), "A name is 1 to 64 characters.")
	}
	in := oidcInput(ClientPublic, "")
	in.Spec.RedirectURIs = nil
	refusal(t, add(in), "Add at least one address.")
	acs := samlInput(true)
	acs.Spec.EntityID, acs.Spec.ACS = "urn:other", nil
	refusal(t, add(acs), "Add at least one address.")
	many := make([]string, 21)
	for i := range many {
		many[i] = "https://pve.example/cb" + strings.Repeat("x", i)
	}
	in = oidcInput(ClientPublic, "")
	in.Spec.RedirectURIs = many
	refusal(t, add(in), "Too many addresses: at most 20.")
	in = oidcInput(ClientPublic, "")
	in.Spec.PostLogoutURIs = many
	refusal(t, add(in), "Too many addresses: at most 20.")
	acs.Spec.ACS = many
	refusal(t, add(acs), "Too many addresses: at most 20.")

	// The edit rules, over a stored PKCE server and the stored device.
	pl, err := r.svc.CheckAdd(ctx, oidcInput(ClientPublic, ""))
	if err != nil {
		t.Fatal(err)
	}
	jobID, _ := r.submit(t, KindAdd, pl)
	if _, err := r.step(t, KindAdd, jobID, pl.Spec); err != nil {
		t.Fatal(err)
	}
	rows, _ := r.store.List(ctx)
	device, server := rows[0].ID(), rows[1].ID()
	edit := func(id string, in Input) (*Payload, error) { return r.svc.CheckEdit(ctx, id, in) }
	kindChange := oidcInput(ClientPublic, "")
	kindChange.Protocol = ProtocolSAML
	_, err = edit(server, kindChange)
	refusal(t, err, "An app's kind and protocol can't be changed. Remove it and add it again.")
	moved := samlInput(true)
	moved.Spec.EntityID = "https://fw2.example/saml"
	_, err = edit(device, moved)
	refusal(t, err, "An entity ID can't be changed. Remove the device and add it again.")
	_, err = edit(server, oidcInput(ClientSecret, ""))
	refusal(t, err, "Switching to a client secret needs the secret. Type or generate one.")
	if _, err := edit("ext-999", oidcInput(ClientPublic, "")); err == nil {
		t.Error("an unknown id passed")
	} else if var404 := (*Refusal)(nil); !errors.As(err, &var404) || var404.Code != CodeNotFound {
		t.Errorf("an unknown id: %v, want client_not_found", err)
	}

	// Secret to PKCE passes and marks the secret for deletion.
	if err := r.store.Update(ctx, Row{Seq: rows[1].Seq, Name: "Proxmox", Shape: ShapeRole, State: StateReady, SecretSet: true,
		Spec: `{"name":"Proxmox","client":"secret","redirectUris":["https://pve.example/cb"]}`}); err != nil {
		t.Fatal(err)
	}
	pl, err = edit(server, oidcInput(ClientPublic, ""))
	if err != nil || !pl.Spec.DropSecret || pl.Spec.SecretHeld {
		t.Errorf("secret to PKCE: %+v, %v", pl, err)
	}
}

// A confidential add or edit with the secret store down refuses before
// anything is held.
func TestCheck_StoreDown(t *testing.T) {
	r := newRig(t)
	r.ready = errBoom
	v := secret.New([]byte(goodSecret))
	in := oidcInput(ClientSecret, "")
	in.Secret = v
	if _, err := r.svc.CheckAdd(t.Context(), in); !errors.Is(err, ErrStoreUnavailable) {
		t.Errorf("err %v, want ErrStoreUnavailable", err)
	}
	if v.Len() != 0 {
		t.Error("the refused secret was not destroyed")
	}
	if _, err := r.svc.CheckAdd(t.Context(), oidcInput(ClientPublic, "")); err != nil {
		t.Errorf("a PKCE add with the store down: %v", err)
	}
}
