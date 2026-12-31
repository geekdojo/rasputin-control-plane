package runnernet

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// TC-1218-11: the order check over iptables-save and ip6tables-save
// fixtures. Each refusing case is not_confirmed; DROPs and other units'
// exact rules ahead pass.
func TestTC1218_11_VerifyOrderCheck(t *testing.T) {
	type seed struct {
		fam   Family
		table string
		line  string
	}
	cases := []struct {
		name  string
		seeds []seed
		pass  bool
	}{
		{"nothing ahead", nil, true},
		{"a DROP ahead", []seed{{IPv4, "raw", "-A PREROUTING -d 172.18.0.2/32 ! -i br-0123456789ab -j DROP"}}, true},
		{"Docker's drop naming our bridge", []seed{{IPv4, "raw", "-A PREROUTING -d 172.18.0.2/32 ! -i rrpi7 -j DROP"}}, true},
		{"another unit's jump", []seed{{IPv4, "mangle", "-A FORWARD -i rrpee1 -j RRP-ee1"}}, true},
		{"another unit's host deny", []seed{{IPv4, "raw", "-A PREROUTING -i rrpie1 -m addrtype --dst-type LOCAL -j DROP"}}, true},
		{"another unit's ip6 drop", []seed{{IPv6, "mangle", "-A PREROUTING -i rrpse1 -j DROP"}}, true},
		{"an ACCEPT ahead", []seed{{IPv4, "mangle", "-A FORWARD -i eth0 -j ACCEPT"}}, false},
		{"a jump to a foreign chain", []seed{{IPv4, "mangle", "-A FORWARD -j ts-forward"}}, false},
		{"rrp+ accept", []seed{{IPv4, "mangle", "-A FORWARD -i rrp+ -j ACCEPT"}}, false},
		{"a RETURN", []seed{{IPv4, "raw", "-A PREROUTING -j RETURN"}}, false},
		{"a non-exact rule naming a unit bridge", []seed{{IPv4, "mangle", "-A FORWARD -i rrps7 -j RRP-e7"}}, false},
		{"another unit's jump with a twist", []seed{{IPv4, "mangle", "-A FORWARD -i rrpee1 -p tcp -j RRP-ee1"}}, false},
		{"an ACCEPT ahead in ip6 mangle", []seed{{IPv6, "mangle", "-A PREROUTING -j ACCEPT"}}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t, nil)
			r.mustPrepare("7", specHome)
			for _, s := range c.seeds {
				r.nf.seed(s.fam, s.table, s.line, 0)
			}
			err := r.s.Verify(context.Background(), "7")
			if c.pass && err != nil {
				t.Fatalf("Verify: %v", err)
			}
			if !c.pass && ReasonOf(err) != ReasonNotConfirmed {
				t.Fatalf("Verify = %v, want not_confirmed", err)
			}
		})
	}

	t.Run("a rule that fails -C", func(t *testing.T) {
		r := newRig(t, nil)
		r.mustPrepare("7", specHome)
		r.nf.failCheck = func(rule Rule) (bool, error) { return rule.Chain != "RRP-w7" || rule.Args[0] != "-j", nil }
		if err := r.s.Verify(context.Background(), "7"); ReasonOf(err) != ReasonNotConfirmed {
			t.Fatalf("Verify = %v", err)
		}
	})
	for name, text := range map[string]string{
		"unparseable":      "*raw\n-A PREROUTING -j DROP\n",
		"garbage":          "this is not save output\n",
		"empty":            "",
		"rule outside":     "-A FORWARD -j DROP\n",
		"missing our rule": "*raw\n:PREROUTING ACCEPT [0:0]\nCOMMIT\n*mangle\n:FORWARD ACCEPT [0:0]\nCOMMIT\n",
	} {
		t.Run("save "+name, func(t *testing.T) {
			r := newRig(t, nil)
			r.mustPrepare("7", specHome)
			r.nf.saveText[IPv4] = text
			if err := r.s.Verify(context.Background(), "7"); ReasonOf(err) != ReasonNotConfirmed {
				t.Fatalf("Verify = %v", err)
			}
		})
	}
	t.Run("save fails", func(t *testing.T) {
		r := newRig(t, nil)
		r.mustPrepare("7", specHome)
		r.nf.failSave[IPv6] = errors.New("ip6tables-save: exit 1")
		if err := r.s.Verify(context.Background(), "7"); ReasonOf(err) != ReasonNotConfirmed {
			t.Fatalf("Verify = %v", err)
		}
	})
	t.Run("a broken unit", func(t *testing.T) {
		r := newRig(t, nil)
		r.mustPrepare("7", specHome)
		r.s.setBroken("7", errors.New("synthetic"))
		err := r.s.Verify(context.Background(), "7")
		if ReasonOf(err) != ReasonNotConfirmed || !strings.Contains(err.Error(), "broken") {
			t.Fatalf("Verify = %v", err)
		}
	})
	t.Run("an unknown unit", func(t *testing.T) {
		r := newRig(t, nil)
		if err := r.s.Verify(context.Background(), "8"); ReasonOf(err) != ReasonUnknownUnit {
			t.Fatalf("Verify = %v", err)
		}
	})
}
