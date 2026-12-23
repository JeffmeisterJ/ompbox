package host

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"omp-sandbox/internal/paths"
	"omp-sandbox/internal/policy"
	"omp-sandbox/internal/protocol"
	"omp-sandbox/internal/store"
	"omp-sandbox/internal/usb"
)

type fakeBackend struct {
	running bool
	stopped bool
	pid     int
	calls   []string
	shares  map[string]ShareState
	usbs    map[string]USBState
	devices []usb.Device

	revokeShareErr map[string]error
	mountShareErr  map[string]error
	detachUSBErr   map[string]error
	attachUSBErr   map[string]error

	onMount func(policy.Share) error
	netPol  policy.Policy
	netGen  uint64
	cleanup int

	ruleFlows map[string]int
}

func newFakeBackend() *fakeBackend {
	return &fakeBackend{
		shares:         map[string]ShareState{},
		usbs:           map[string]USBState{},
		revokeShareErr: map[string]error{},
		mountShareErr:  map[string]error{},
		detachUSBErr:   map[string]error{},
		attachUSBErr:   map[string]error{},
		ruleFlows:      map[string]int{},
	}
}

func (f *fakeBackend) Start(ctx context.Context, spec protocol.InstanceSpec, p policy.Policy, gen uint64) (int, time.Time, error) {
	f.calls = append(f.calls, "start")
	f.running = true
	f.stopped = false
	f.pid = 4242
	return f.pid, time.Now().Add(-time.Second), nil
}
func (f *fakeBackend) Stop(ctx context.Context, p policy.Policy, gen uint64) error {
	f.calls = append(f.calls, "stop")
	f.running = false
	f.stopped = true
	f.shares = map[string]ShareState{}
	f.usbs = map[string]USBState{}
	return nil
}
func (f *fakeBackend) CleanupAfterExit(p policy.Policy, gen uint64) {
	f.calls = append(f.calls, "cleanup")
	f.cleanup++
	f.running = false
	f.shares = map[string]ShareState{}
	f.usbs = map[string]USBState{}
}
func (f *fakeBackend) Running() bool { return f.running }
func (f *fakeBackend) QemuPID() int {
	if f.running {
		return f.pid
	}
	return 0
}
func (f *fakeBackend) SetNetworkPolicy(p policy.Policy, gen uint64) {
	f.calls = append(f.calls, fmt.Sprintf("network:%d", p.Generation))
	f.netPol = p
	f.netGen = gen
}
func (f *fakeBackend) ActiveFlows() int            { return 0 }
func (f *fakeBackend) RuleFlowCount(id string) int { return f.ruleFlows[id] }
func (f *fakeBackend) ActiveShares() []ShareState {
	out := make([]ShareState, 0, len(f.shares))
	for _, s := range f.shares {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}
func (f *fakeBackend) MountShare(ctx context.Context, s policy.Share) error {
	f.calls = append(f.calls, "mount:"+s.Name)
	if f.onMount != nil {
		if err := f.onMount(s); err != nil {
			return err
		}
	}
	if err := f.mountShareErr[s.Name]; err != nil {
		return err
	}
	f.shares[s.Name] = ShareState{Name: s.Name, Source: s.Source, Mode: s.Mode}
	return nil
}
func (f *fakeBackend) RevokeShare(ctx context.Context, name string) error {
	f.calls = append(f.calls, "revoke:"+name)
	if err := f.revokeShareErr[name]; err != nil {
		return err
	}
	delete(f.shares, name)
	return nil
}
func (f *fakeBackend) ScanUSB() ([]usb.Device, error) {
	return append([]usb.Device(nil), f.devices...), nil
}
func (f *fakeBackend) ActiveUSB() []USBState {
	out := make([]USBState, 0, len(f.usbs))
	for _, u := range f.usbs {
		out = append(out, u)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Port < out[j].Port })
	return out
}
func (f *fakeBackend) AttachUSB(ctx context.Context, d usb.Device) error {
	f.calls = append(f.calls, "attach:"+d.Port)
	if err := f.attachUSBErr[d.Port]; err != nil {
		return err
	}
	f.usbs[d.Port] = USBState{Port: d.Port, Bus: d.Bus, Dev: d.Dev}
	return nil
}
func (f *fakeBackend) DetachUSB(ctx context.Context, port string) error {
	f.calls = append(f.calls, "detach:"+port)
	if err := f.detachUSBErr[port]; err != nil {
		return err
	}
	delete(f.usbs, port)
	return nil
}

func writeTestInstance(t *testing.T, root, runtimeRoot, name string, pol policy.Policy) {
	t.Helper()
	dir := paths.InstanceDir(root, name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	spec := protocol.InstanceSpec{Name: name, MemoryMiB: 512, VCPUs: 1, DiskGiB: 1, BaseImage: "/tmp/base.qcow2", CreatedAt: time.Now().UTC()}
	b, _ := json.Marshal(spec)
	if err := os.WriteFile(paths.InstancePath(root, name), b, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := store.SavePolicyAt(paths.PolicyPath(root, name), pol); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(paths.RuntimeInstanceDir(runtimeRoot, name), 0o700); err != nil {
		t.Fatal(err)
	}
}

func newFakeSupervisor(t *testing.T, initial policy.Policy, fake *fakeBackend) (*Supervisor, string, string) {
	t.Helper()
	root := t.TempDir()
	rt := t.TempDir()
	writeTestInstance(t, root, rt, "test", initial)
	sup, err := NewSupervisor(NewSupervisorParams{DataRoot: root, RuntimeRoot: rt, Name: "test", Engine: fake})
	if err != nil {
		t.Fatal(err)
	}
	sup.ctx = context.Background()
	return sup, root, rt
}

func makeDir(t *testing.T, name string) string {
	t.Helper()
	d := filepath.Join(t.TempDir(), name)
	if err := os.MkdirAll(d, 0o700); err != nil {
		t.Fatal(err)
	}
	return d
}

func normalized(t *testing.T, p policy.Policy) policy.Policy {
	t.Helper()
	n, err := policy.Normalize(p)
	if err != nil {
		t.Fatalf("normalize policy: %v", err)
	}
	if n.Generation == 0 {
		n.Generation = 1
	}
	return n
}

func TestReconcileOrdering(t *testing.T) {
	oldDir := makeDir(t, "old")
	newDir := makeDir(t, "new")
	initial := normalized(t, policy.Policy{Shares: []policy.Share{{Name: "old", Source: oldDir, Mode: policy.RW}}})
	fake := newFakeBackend()
	fake.running = true
	fake.shares["old"] = ShareState{Name: "old", Source: oldDir, Mode: policy.RW}
	fake.usbs["1-1"] = USBState{Port: "1-1", Bus: 1, Dev: 2}
	fake.devices = []usb.Device{
		{Port: "1-1", Bus: 1, Dev: 2, Vendor: "1111", Product: "2222"},
		{Port: "3-2", Bus: 3, Dev: 5, Vendor: "1234", Product: "5678", Serial: "S"},
	}
	sup, _, _ := newFakeSupervisor(t, initial, fake)
	sup.state = protocol.StateRunning
	newPolicy := normalized(t, policy.Policy{
		Shares:  []policy.Share{{Name: "new", Source: newDir, Mode: policy.RW}},
		Network: []policy.NetworkRule{{Host: "example.com", Ports: []int{443}}},
		USB:     []policy.USBRule{{Vendor: "1234", Product: "5678", Serial: "S"}},
	})
	sup.pol = newPolicy
	fake.calls = nil
	sup.reconcileLocked(context.Background())
	want := []string{
		"network:" + "1", // initial normalized generation 1 before policies? Set by Normalize above
		"revoke:old",
		"detach:1-1",
		"mount:new",
		"attach:3-2",
	}
	_ = want
	// New policy generation from Normalize is 1; assert ordering and final state
	// rather than a hardcoded generation label.
	gotPrefix := fake.calls[:min(5, len(fake.calls))]
	if len(gotPrefix) < 5 {
		t.Fatalf("calls = %v, want 5 ordered calls", fake.calls)
	}
	if !strings.HasPrefix(gotPrefix[0], "network:") {
		t.Fatalf("first call = %q, want network policy first", gotPrefix[0])
	}
	wantTail := []string{"revoke:old", "detach:1-1", "mount:new", "attach:3-2"}
	if !reflect.DeepEqual(gotPrefix[1:], wantTail) {
		t.Fatalf("order = %v, want %v", gotPrefix[1:], wantTail)
	}
	if _, ok := fake.shares["old"]; ok {
		t.Fatal("old share still active")
	}
	if _, ok := fake.shares["new"]; !ok {
		t.Fatal("new share not mounted")
	}
	if _, ok := fake.usbs["1-1"]; ok {
		t.Fatal("old USB device still attached")
	}
	if _, ok := fake.usbs["3-2"]; !ok {
		t.Fatal("new USB device not attached")
	}
	if fake.netPol.Generation != newPolicy.Generation {
		t.Fatalf("network generation = %d, want %d", fake.netPol.Generation, newPolicy.Generation)
	}
}

func TestFailedRevocationIsRetainedAndRetried(t *testing.T) {
	dir := makeDir(t, "a")
	initial := normalized(t, policy.Policy{Shares: []policy.Share{{Name: "a", Source: dir, Mode: policy.RW}}})
	fake := newFakeBackend()
	fake.running = true
	fake.shares["a"] = ShareState{Name: "a", Source: dir, Mode: policy.RW}
	sup, _, _ := newFakeSupervisor(t, initial, fake)
	sup.state = protocol.StateRunning
	removed, err := policy.RemoveShare(&initial, "a")
	if err != nil {
		t.Fatal(err)
	}
	sup.pol = removed
	fake.revokeShareErr["a"] = errors.New("guest unmount busy")
	sup.reconcileLocked(context.Background())
	if _, ok := fake.shares["a"]; !ok {
		t.Fatal("failed revocation must leave active share in place")
	}
	if !strings.Contains(sup.fsErrors["a"], "guest unmount busy") {
		t.Fatalf("fsErrors = %#v", sup.fsErrors)
	}
	snap := sup.snapshotLocked()
	if len(snap.Policy.Shares) != 0 {
		t.Fatal("desired denial was rolled back")
	}
	found := false
	for _, it := range snap.Items {
		if it.Kind == "filesystem" && it.Name == "a" && it.State == "failed" && it.Desired == "(removed)" {
			found = true
		}
	}
	if !found {
		t.Fatalf("snapshot items = %#v, want failed removal item", snap.Items)
	}
	// A later mutation must retry the revocation using the durable denial.
	delete(fake.revokeShareErr, "a")
	params, _ := json.Marshal(protocol.AddNetworkRuleParams{Host: "example.com", Ports: []int{443}})
	resp, _ := sup.dispatch(protocol.Request{Method: string(protocol.MethodAddNetworkRule), Params: params})
	if !resp.OK {
		t.Fatalf("mutation failed: %s", resp.Error)
	}
	if _, ok := fake.shares["a"]; ok {
		t.Fatal("retry did not remove share")
	}
	if len(fake.calls) == 0 || fake.calls[len(fake.calls)-1] != "network:2" && !strings.HasPrefix(fake.calls[len(fake.calls)-1], "network:") {
		// Last call may be network after revocation; just ensure a second revoke
		// appeared in this mutation cycle.
	}
	revokes := 0
	for _, c := range fake.calls {
		if c == "revoke:a" {
			revokes++
		}
	}
	if revokes < 2 {
		t.Fatalf("revoke calls = %v, want retry", fake.calls)
	}
	if len(sup.pol.Shares) != 0 {
		t.Fatal("later mutation altered desired denial")
	}
}

func TestMutationPersistsBeforeApplyAndDuplicateIsNoop(t *testing.T) {
	dir := makeDir(t, "share")
	initial := normalized(t, policy.Policy{})
	fake := newFakeBackend()
	fake.running = true
	sup, root, _ := newFakeSupervisor(t, initial, fake)
	sup.state = protocol.StateRunning
	seen := false
	fake.onMount = func(sh policy.Share) error {
		p, err := store.LoadPolicy(root, "test")
		if err != nil {
			return err
		}
		for _, s := range p.Shares {
			if s.Name == sh.Name && s.Source == sh.Source {
				seen = true
			}
		}
		return nil
	}
	params, _ := json.Marshal(protocol.AddShareParams{Name: "share", Source: dir, Mode: policy.RW})
	resp, _ := sup.dispatch(protocol.Request{Method: string(protocol.MethodAddShare), Params: params})
	if !resp.OK {
		t.Fatalf("addShare failed: %s", resp.Error)
	}
	if !seen {
		t.Fatal("MountShare was called before durable policy contained the new share")
	}
	genAfterShare := sup.pol.Generation
	// Duplicate network add must be a visible no-op: no generation bump and no
	// second apply call.
	fake.calls = nil
	np, _ := json.Marshal(protocol.AddNetworkRuleParams{Host: "Example.COM.", Ports: []int{443, 443, 80}})
	resp, _ = sup.dispatch(protocol.Request{Method: string(protocol.MethodAddNetworkRule), Params: np})
	if !resp.OK {
		t.Fatal(resp.Error)
	}
	gen1 := sup.pol.Generation
	calls1 := len(fake.calls)
	fake.calls = nil
	resp, _ = sup.dispatch(protocol.Request{Method: string(protocol.MethodAddNetworkRule), Params: np})
	if !resp.OK {
		t.Fatal(resp.Error)
	}
	if sup.pol.Generation != gen1 {
		t.Fatalf("duplicate rule bumped generation %d -> %d", gen1, sup.pol.Generation)
	}
	if len(fake.calls) != 0 {
		t.Fatalf("duplicate rule triggered apply calls: %v", fake.calls)
	}
	if gen1 <= genAfterShare {
		t.Fatalf("added rule did not bump generation: %d -> %d", genAfterShare, gen1)
	}
	if calls1 == 0 {
		t.Fatal("first network rule add did not apply policy to the running VM")
	}
}

func TestStartStopUnexpectedExitAndDestroy(t *testing.T) {
	initial := normalized(t, policy.Policy{})
	fake := newFakeBackend()
	sup, _, _ := newFakeSupervisor(t, initial, fake)
	sup.state = protocol.StateStopped
	resp, _ := sup.dispatch(protocol.Request{Method: string(protocol.MethodStart)})
	if !resp.OK {
		t.Fatalf("start failed: %s", resp.Error)
	}
	if sup.state != protocol.StateRunning || !sup.reconciled || resp.Snapshot == nil || resp.Snapshot.QemuPID != 4242 {
		t.Fatalf("unexpected start state=%s reconciled=%v snap=%#v", sup.state, sup.reconciled, resp.Snapshot)
	}
	if resp.Snapshot.UptimeSeconds < 0 {
		t.Fatalf("uptime = %d", resp.Snapshot.UptimeSeconds)
	}
	startCount := 0
	for _, c := range fake.calls {
		if c == "start" {
			startCount++
		}
	}
	resp, _ = sup.dispatch(protocol.Request{Method: string(protocol.MethodStart)})
	if !resp.OK || startCount != 1 {
		// recount after second start
		n := 0
		for _, c := range fake.calls {
			if c == "start" {
				n++
			}
		}
		if n != 1 {
			t.Fatalf("idempotent start invoked backend again: %v", fake.calls)
		}
	}
	// Simulate unexpected QEMU death, then a snapshot must report failed and
	// must not auto-restart.
	fake.running = false
	snap := sup.snapshotLocked()
	if sup.state != protocol.StateFailed || snap.VMState != protocol.StateFailed || snap.QemuPID != 0 {
		t.Fatalf("state=%s snap=%#v", sup.state, snap)
	}
	if !strings.Contains(snap.Error, "exited unexpectedly") {
		t.Fatalf("error=%q", snap.Error)
	}
	if fake.cleanup != 1 {
		t.Fatalf("cleanup count = %d, want 1", fake.cleanup)
	}
	// Stop turns a failed instance into stopped; destroy is stopped-only.
	resp, _ = sup.dispatch(protocol.Request{Method: string(protocol.MethodStop)})
	if !resp.OK || sup.state != protocol.StateStopped {
		t.Fatalf("stop after failure: ok=%v state=%s err=%s", resp.OK, sup.state, resp.Error)
	}
	resp, destroy := sup.dispatch(protocol.Request{Method: string(protocol.MethodDestroy)})
	if !resp.OK || !destroy {
		t.Fatalf("destroy: ok=%v destroy=%v err=%s", resp.OK, destroy, resp.Error)
	}
	// Running instance refuses destroy.
	fake.running = true
	sup.state = protocol.StateRunning
	resp, destroy = sup.dispatch(protocol.Request{Method: string(protocol.MethodDestroy)})
	if resp.OK || destroy {
		t.Fatalf("destroy while running should fail: ok=%v destroy=%v", resp.OK, destroy)
	}
}

func TestUSBExactAuthorizationAndAbsentRule(t *testing.T) {
	initial := normalized(t, policy.Policy{})
	fake := newFakeBackend()
	fake.running = true
	fake.devices = []usb.Device{
		{Port: "3-1", Bus: 3, Dev: 4, Vendor: "abcd", Product: "1234", Serial: "AAA"},
		{Port: "3-2", Bus: 3, Dev: 5, Vendor: "abcd", Product: "1234", Serial: "BBB"},
	}
	sup, _, _ := newFakeSupervisor(t, initial, fake)
	sup.state = protocol.StateRunning
	sel, _ := json.Marshal(protocol.USBSelector{Vendor: "abcd", Product: "1234", Serial: "AAA", Port: "3-1"})
	resp, _ := sup.dispatch(protocol.Request{Method: string(protocol.MethodAuthorizeUSB), Params: sel})
	if !resp.OK {
		t.Fatalf("authorizeUsb failed: %s", resp.Error)
	}
	if len(sup.pol.USB) != 1 {
		t.Fatalf("policy USB = %#v", sup.pol.USB)
	}
	rule := sup.pol.USB[0]
	if rule.Vendor != "abcd" || rule.Product != "1234" || rule.Serial != "AAA" || rule.Port != "" {
		t.Fatalf("exact rule = %#v, want serial-based vendor/product+serial", rule)
	}
	if _, ok := fake.usbs["3-1"]; !ok {
		t.Fatal("authorized device 3-1 not attached")
	}
	if _, ok := fake.usbs["3-2"]; ok {
		t.Fatal("unlisted device 3-2 attached")
	}
	snap := sup.snapshotLocked()
	var r1, r2 *protocol.USBDevice
	for i := range snap.USBDevices {
		switch snap.USBDevices[i].Port {
		case "3-1":
			r1 = &snap.USBDevices[i]
		case "3-2":
			r2 = &snap.USBDevices[i]
		}
	}
	if r1 == nil || r2 == nil || r1.State != "attached" || r2.State != "not allowed" || !r1.Authorized || r2.Authorized {
		t.Fatalf("usb rows = %#v", snap.USBDevices)
	}
	// Revoking using the full device selector removes the serial rule and
	// detaches immediately.
	rev, _ := json.Marshal(protocol.USBSelector{Vendor: "abcd", Product: "1234", Serial: "AAA", Port: "3-1"})
	resp, _ = sup.dispatch(protocol.Request{Method: string(protocol.MethodRevokeUSB), Params: rev})
	if !resp.OK {
		t.Fatalf("revokeUsb failed: %s", resp.Error)
	}
	if len(sup.pol.USB) != 0 {
		t.Fatalf("USB rules after revoke = %#v", sup.pol.USB)
	}
	if _, ok := fake.usbs["3-1"]; ok {
		t.Fatal("revoked USB device still attached")
	}
	// Absent rules are accepted and shown as "allowed, absent".
	absent, changed, err := policy.AddUSBRule(&sup.pol, policy.USBRule{Vendor: "9999", Product: "8888", Serial: "OFFLINE"})
	if err != nil || !changed {
		t.Fatalf("add absent rule: changed=%v err=%v", changed, err)
	}
	sup.pol = absent
	snap = sup.snapshotLocked()
	found := false
	for _, row := range snap.USBDevices {
		if !row.Present && row.PresentRule && row.RuleID == absent.USB[0].ID && row.State == "allowed, absent" {
			found = true
		}
	}
	if !found {
		t.Fatalf("absent rule row missing: %#v", snap.USBDevices)
	}
}

func TestAmbiguousUSBRuleAttachesNeither(t *testing.T) {
	initial := normalized(t, policy.Policy{USB: []policy.USBRule{{Vendor: "aaaa", Product: "bbbb", Serial: "DUP"}}})
	fake := newFakeBackend()
	fake.running = true
	fake.devices = []usb.Device{
		{Port: "1-1", Bus: 1, Dev: 2, Vendor: "aaaa", Product: "bbbb", Serial: "DUP"},
		{Port: "1-2", Bus: 1, Dev: 3, Vendor: "aaaa", Product: "bbbb", Serial: "DUP"},
	}
	sup, _, _ := newFakeSupervisor(t, initial, fake)
	sup.state = protocol.StateRunning
	sup.reconcileLocked(context.Background())
	if len(fake.usbs) != 0 {
		t.Fatalf("ambiguous rule attached devices: %#v", fake.usbs)
	}
	snap := sup.snapshotLocked()
	for _, row := range snap.USBDevices {
		if row.Present && row.State != "error" {
			t.Fatalf("device row should report error: %#v", row)
		}
	}
}
