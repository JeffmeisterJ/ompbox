package host

import (
	"encoding/json"
	"testing"

	"ompbox/internal/policy"
	"ompbox/internal/protocol"
	"ompbox/internal/store"
)

func TestPortForwardSupervisorMutationsPersistAndReportStatus(t *testing.T) {
	initial := normalized(t, policy.Empty())
	fake := newFakeBackend()
	fake.running = true
	sup, root, _ := newFakeSupervisor(t, initial, fake)
	sup.state = protocol.StateRunning

	add := protocol.AddPortForwardParams{HostPort: 18080, GuestPort: 8000}
	params, _ := json.Marshal(add)
	resp, _ := sup.dispatch(protocol.Request{Method: string(protocol.MethodAddPortForward), Params: params})
	if !resp.OK {
		t.Fatalf("addPortForward failed: %s", resp.Error)
	}
	if len(sup.pol.PortForwards) != 1 || sup.pol.PortForwards[0].GuestAddress != "127.0.0.1" {
		t.Fatalf("added forwards = %+v", sup.pol.PortForwards)
	}
	forwardID := sup.pol.PortForwards[0].ID
	persisted, err := store.LoadPolicy(root, "test")
	if err != nil {
		t.Fatal(err)
	}
	if len(persisted.PortForwards) != 1 || persisted.PortForwards[0].ID != forwardID {
		t.Fatalf("persisted forwards = %+v", persisted.PortForwards)
	}
	if resp.Snapshot == nil || !hasPortForwardItem(resp.Snapshot.Items, forwardID, "active") {
		t.Fatalf("snapshot does not report active forward: %+v", resp.Snapshot)
	}

	// Exact duplicate is a no-op; a conflicting host port is rejected.
	gen := sup.pol.Generation
	resp, _ = sup.dispatch(protocol.Request{Method: string(protocol.MethodAddPortForward), Params: params})
	if !resp.OK || sup.pol.Generation != gen || len(sup.pol.PortForwards) != 1 {
		t.Fatalf("duplicate add changed policy: ok=%v gen=%d policy=%+v", resp.OK, sup.pol.Generation, sup.pol)
	}
	conflict, _ := json.Marshal(protocol.AddPortForwardParams{HostPort: 18080, GuestPort: 8001})
	resp, _ = sup.dispatch(protocol.Request{Method: string(protocol.MethodAddPortForward), Params: conflict})
	if resp.OK || sup.pol.Generation != gen {
		t.Fatalf("conflicting add: ok=%v error=%q policy=%+v", resp.OK, resp.Error, sup.pol)
	}

	update := protocol.UpdatePortForwardParams{ID: forwardID, HostPort: 18080, GuestAddress: "10.0.2.15", GuestPort: 8001}
	params, _ = json.Marshal(update)
	resp, _ = sup.dispatch(protocol.Request{Method: string(protocol.MethodUpdatePortForward), Params: params})
	if !resp.OK || sup.pol.Generation != gen+1 {
		t.Fatalf("updatePortForward failed: ok=%v error=%q policy=%+v", resp.OK, resp.Error, sup.pol)
	}
	updatedID := sup.pol.PortForwards[0].ID
	if updatedID == forwardID || sup.pol.PortForwards[0].GuestAddress != "10.0.2.15" || sup.pol.PortForwards[0].GuestPort != 8001 {
		t.Fatalf("updated forward = %+v", sup.pol.PortForwards[0])
	}
	persisted, err = store.LoadPolicy(root, "test")
	if err != nil || len(persisted.PortForwards) != 1 || persisted.PortForwards[0].ID != updatedID {
		t.Fatalf("persisted update = %+v, err=%v", persisted.PortForwards, err)
	}

	remove := protocol.RemovePortForwardParams{ID: updatedID}
	params, _ = json.Marshal(remove)
	resp, _ = sup.dispatch(protocol.Request{Method: string(protocol.MethodRemovePortForward), Params: params})
	if !resp.OK || len(sup.pol.PortForwards) != 0 || sup.pol.Generation != gen+2 {
		t.Fatalf("removePortForward failed: ok=%v error=%q policy=%+v", resp.OK, resp.Error, sup.pol)
	}
	persisted, err = store.LoadPolicy(root, "test")
	if err != nil || len(persisted.PortForwards) != 0 {
		t.Fatalf("persisted removal = %+v, err=%v", persisted.PortForwards, err)
	}
}

func TestPortForwardSupervisorReportsListenerFailure(t *testing.T) {
	initial := normalized(t, policy.Policy{PortForwards: []policy.PortForward{{HostPort: 18080, GuestPort: 8000}}})
	fake := newFakeBackend()
	fake.running = true
	fake.forwardStates = []PortForwardState{{HostPort: 18080, Error: "address already in use"}}
	sup, _, _ := newFakeSupervisor(t, initial, fake)
	sup.state = protocol.StateRunning
	snap := sup.snapshotLocked()
	if !hasPortForwardItem(snap.Items, sup.pol.PortForwards[0].ID, "failed") {
		t.Fatalf("failed listener not reported: %+v", snap.Items)
	}
}

func hasPortForwardItem(items []protocol.ItemStatus, id, state string) bool {
	for _, item := range items {
		if item.Kind == "port_forward" && item.ID == id && item.State == state {
			return true
		}
	}
	return false
}
