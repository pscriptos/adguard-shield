package firewall

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
)

const (
	create4    = "ipset create adguard_shield_v4 hash:net family inet timeout 0 maxelem 262144 -exist"
	createTmp4 = "ipset create adguard_shield_v4_tmp hash:net family inet timeout 0 maxelem 262144 -exist"
	swap4      = "ipset swap adguard_shield_v4_tmp adguard_shield_v4"
	destroy4   = "ipset destroy adguard_shield_v4_tmp"
	drop4      = "iptables -I ADGUARD_SHIELD -m set --match-set adguard_shield_v4 src -j DROP"
)

func listOutput(set string, maxelem, entries int) string {
	return fmt.Sprintf("Name: %s\nType: hash:net\nRevision: 7\nHeader: family inet hashsize 16384 maxelem %d timeout 0 bucketsize 12 initval 0x82d1ccfc\nSize in memory: 1507760\nReferences: 1\nNumber of entries: %d\n", set, maxelem, entries)
}

// existingSet simuliert ein vorhandenes v4-Set mit abweichendem maxelem.
func existingSet(maxelem int) *fakeExec {
	return &fakeExec{
		failChecks: true,
		missing:    map[string]bool{create4: true},
		outputs: map[string]string{
			"ipset list -t adguard_shield_v4": listOutput("adguard_shield_v4", maxelem, 2),
			"ipset save adguard_shield_v4": "create adguard_shield_v4 hash:net family inet hashsize 1024 maxelem 65536 timeout 0\n" +
				"add adguard_shield_v4 203.0.113.7 timeout 0\nadd adguard_shield_v4 198.51.100.0/24 timeout 55\n",
		},
	}
}

func setupWith(ex *fakeExec) error {
	return New(ex, "ADGUARD_SHIELD", []string{"53"}, "host", false).Setup(context.Background())
}

func TestSetupKeepsMatchingSet(t *testing.T) {
	ex := &fakeExec{}
	if err := setupWith(ex); err != nil {
		t.Fatal(err)
	}
	if slices.Contains(ex.calls, swap4) || len(ex.inputs) != 0 {
		t.Fatalf("matching set must not be touched: %v", ex.calls)
	}
}

func TestSetupGrowsSmallerSet(t *testing.T) {
	ex := existingSet(65536)
	if err := setupWith(ex); err != nil {
		t.Fatal(err)
	}
	want := "add adguard_shield_v4_tmp 203.0.113.7 timeout 0\nadd adguard_shield_v4_tmp 198.51.100.0/24 timeout 55\n"
	if len(ex.inputs) != 1 || ex.inputs[0] != want {
		t.Fatalf("copied entries: %q", ex.inputs)
	}
	// Erst Rest eines alten Laufs weg, dann anlegen, kopieren, tauschen, aufraeumen.
	last := -1
	for _, step := range []string{destroy4, createTmp4, "ipset save adguard_shield_v4", "ipset restore -exist", swap4, destroy4} {
		i := slices.Index(ex.calls[last+1:], step)
		if i < 0 {
			t.Fatalf("missing or misplaced step %q in:\n%s", step, strings.Join(ex.calls, "\n"))
		}
		last += i + 1
	}
}

func TestSetupNeverShrinksSet(t *testing.T) {
	ex := existingSet(1048576)
	if err := setupWith(ex); err != nil {
		t.Fatal(err)
	}
	if slices.Contains(ex.calls, createTmp4) || slices.Contains(ex.calls, swap4) {
		t.Fatalf("larger set must stay: %v", ex.calls)
	}
}

func TestSetupKeepsOldSetWhenResizeFails(t *testing.T) {
	cases := map[string]func(*fakeExec){
		"create":  func(ex *fakeExec) { ex.missing[createTmp4] = true },
		"save":    func(ex *fakeExec) { delete(ex.outputs, "ipset save adguard_shield_v4") },
		"restore": func(ex *fakeExec) { ex.inputErr = errFake },
		"swap":    func(ex *fakeExec) { ex.missing[swap4] = true },
	}
	for name, breakIt := range cases {
		t.Run(name, func(t *testing.T) {
			ex := existingSet(65536)
			breakIt(ex)
			err := setupWith(ex)
			if err == nil || !strings.Contains(err.Error(), "old set stays active") {
				t.Fatalf("unexpected error: %v", err)
			}
			if name != "swap" && slices.Contains(ex.calls, swap4) {
				t.Fatal("must not swap after a failed copy")
			}
			if !slices.Contains(ex.calls, drop4) || !slices.Contains(ex.calls, "iptables -I INPUT -p udp --dport 53 -j ADGUARD_SHIELD") {
				t.Fatalf("rules must still be set up:\n%s", strings.Join(ex.calls, "\n"))
			}
			if slices.Contains(ex.calls, "ipset destroy adguard_shield_v4") {
				t.Fatal("old set must not be destroyed")
			}
		})
	}
}

func TestSetupReportsCreateError(t *testing.T) {
	ex := &fakeExec{missing: map[string]bool{create4: true}}
	if err := setupWith(ex); err == nil || !strings.Contains(err.Error(), "create ipset adguard_shield_v4") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestUsage(t *testing.T) {
	ex := &fakeExec{outputs: map[string]string{
		"ipset list -t adguard_shield_v4": listOutput("adguard_shield_v4", 65536, 38967),
		"ipset list -t adguard_shield_v6": "Name: adguard_shield_v6\n",
	}}
	fw := New(ex, "ADGUARD_SHIELD", nil, "host", false)
	got, err := fw.Usage(context.Background())
	if err == nil || !strings.Contains(err.Error(), "adguard_shield_v6") {
		t.Fatalf("unparsable output must be reported: %v", err)
	}
	if len(got) != 1 || got[0].Entries != 38967 || got[0].MaxElem != 65536 || got[0].Percent() != 59 {
		t.Fatalf("unexpected usage: %+v", got)
	}
}
