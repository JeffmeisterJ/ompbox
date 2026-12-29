package policy

import (
	"fmt"
	"testing"
)

func TestPortForwardNormalizationAndMutations(t *testing.T) {
	p := Empty()
	p.Generation = 3
	added, changed, err := AddPortForward(&p, PortForward{HostPort: 18080, GuestPort: 8000})
	if err != nil || !changed {
		t.Fatalf("AddPortForward: changed=%v err=%v", changed, err)
	}
	if added.Generation != 4 || len(added.PortForwards) != 1 {
		t.Fatalf("added policy = %+v", added)
	}
	forward := added.PortForwards[0]
	if forward.HostPort != 18080 || forward.GuestAddress != "127.0.0.1" || forward.GuestPort != 8000 {
		t.Fatalf("normalized forward = %+v", forward)
	}
	if forward.ID == "" {
		t.Fatal("normalized forward has no ID")
	}

	duplicate, changed, err := AddPortForward(&added, PortForward{HostPort: 18080, GuestAddress: "127.0.0.1", GuestPort: 8000})
	if err != nil || changed || duplicate.Generation != added.Generation {
		t.Fatalf("exact duplicate: changed=%v err=%v policy=%+v", changed, err, duplicate)
	}
	_, _, err = AddPortForward(&added, PortForward{HostPort: 18080, GuestPort: 8001})
	if err == nil {
		t.Fatal("different guest endpoint reused a host port")
	}

	updated, changed, err := UpdatePortForward(&added, forward.ID, PortForward{HostPort: 18080, GuestAddress: "10.0.2.15", GuestPort: 8001})
	if err != nil || !changed || updated.Generation != 5 {
		t.Fatalf("UpdatePortForward: changed=%v err=%v policy=%+v", changed, err, updated)
	}
	if updated.PortForwards[0].GuestAddress != "10.0.2.15" || updated.PortForwards[0].GuestPort != 8001 {
		t.Fatalf("updated forward = %+v", updated.PortForwards[0])
	}
	updatedID := updated.PortForwards[0].ID
	unchanged, changed, err := UpdatePortForward(&updated, updatedID, PortForward{HostPort: 18080, GuestAddress: "10.0.2.15", GuestPort: 8001})
	if err != nil || changed || unchanged.Generation != updated.Generation {
		t.Fatalf("unchanged update: changed=%v err=%v", changed, err)
	}

	removed, changed, err := RemovePortForward(&updated, updatedID)
	if err != nil || !changed || removed.Generation != 6 || len(removed.PortForwards) != 0 {
		t.Fatalf("RemovePortForward: changed=%v err=%v policy=%+v", changed, err, removed)
	}
	if _, _, err := RemovePortForward(&removed, updatedID); err == nil {
		t.Fatal("removed unknown forward without error")
	}
}

func TestPortForwardValidationAndLimits(t *testing.T) {
	for _, forward := range []PortForward{
		{HostPort: 0, GuestPort: 80},
		{HostPort: 65536, GuestPort: 80},
		{HostPort: 8080, GuestPort: 0},
		{HostPort: 8080, GuestPort: 65536},
		{HostPort: 8080, GuestAddress: "localhost", GuestPort: 80},
		{HostPort: 8080, GuestAddress: "::1", GuestPort: 80},
	} {
		if _, err := NormalizePortForward(forward); err == nil {
			t.Errorf("NormalizePortForward accepted %+v", forward)
		}
	}

	p := Empty()
	for i := 0; i < MaxPortForwards; i++ {
		var err error
		var changed bool
		p, changed, err = AddPortForward(&p, PortForward{HostPort: 10000 + i, GuestPort: 8000})
		if err != nil || !changed {
			t.Fatalf("AddPortForward %d: changed=%v err=%v", i, changed, err)
		}
	}
	_, _, err := AddPortForward(&p, PortForward{HostPort: 20000, GuestPort: 8000})
	if err == nil {
		t.Fatal("AddPortForward accepted more than the limit")
	}

	for i := 0; i < 2; i++ {
		if _, err := Normalize(Policy{PortForwards: []PortForward{
			{HostPort: 18080, GuestPort: 8000},
			{HostPort: 18080, GuestPort: 8001},
		}}); err == nil {
			t.Fatalf("Normalize accepted duplicate host port %d", i)
		}
	}
	if err := ValidateAll(Policy{Version: PolicyVersion, Generation: 1, PortForwards: []PortForward{{HostPort: 18080, GuestPort: 8000}}}); err != nil {
		t.Fatalf("ValidateAll rejected valid forward: %v", err)
	}
	if err := ValidateAll(Policy{Version: PolicyVersion, Generation: 1, PortForwards: make([]PortForward, MaxPortForwards+1)}); err == nil {
		t.Fatal("ValidateAll accepted too many forwards")
	}
	if got := (PortForward{HostPort: 18080, GuestAddress: "127.0.0.1", GuestPort: 8000}).String(); got != "127.0.0.1:18080 -> 127.0.0.1:8000" {
		t.Fatalf("forward String() = %q", got)
	}
	if got := fmt.Sprint((PortForward{HostPort: 18080, GuestAddress: "10.0.2.15", GuestPort: 8000})); got == "" {
		t.Fatal("forward formatting produced empty value")
	}
}
