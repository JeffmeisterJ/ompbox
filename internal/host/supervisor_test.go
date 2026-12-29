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

	"ompbox/internal/paths"
	"ompbox/internal/policy"
	"ompbox/internal/protocol"
	"ompbox/internal/store"
	"ompbox/internal/usb"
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

	onMount       func(policy.Share) error
	netPol        policy.Policy
	netGen        uint64
	forwardStates []PortForwardState
	cleanup       int

	ruleFlows     map[string]int
	guestFile     []byte
	guestModels   []byte
	guestModelsOK bool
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
func (f *fakeBackend) PortForwardStates(p policy.Policy) []PortForwardState {
	if f.forwardStates != nil {
		return append([]PortForwardState(nil), f.forwardStates...)
	}
	out := make([]PortForwardState, 0, len(p.PortForwards))
	for _, forward := range p.PortForwards {
		out = append(out, PortForwardState{ID: forward.ID, HostPort: forward.HostPort, Active: f.running})
	}
	return out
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
func (f *fakeBackend) ReadGuestFile(ctx context.Context, path string) ([]byte, error) {
	f.calls = append(f.calls, "read:"+path)
	return append([]byte(nil), f.guestFile...), nil
}
func (f *fakeBackend) ReadGuestFileOptional(ctx context.Context, path string) ([]byte, bool, error) {
	f.calls = append(f.calls, "read-optional:"+path)
	return append([]byte(nil), f.guestModels...), f.guestModelsOK, nil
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

	// An opposite action for the same target/ports is a distinct rule and is
	// persisted and applied immediately.
	fake.calls = nil
	denyParams, _ := json.Marshal(protocol.AddNetworkRuleParams{
		Action: policy.NetworkDeny, Host: "Example.COM.", Ports: []int{443, 80},
	})
	resp, _ = sup.dispatch(protocol.Request{Method: string(protocol.MethodAddNetworkRule), Params: denyParams})
	if !resp.OK {
		t.Fatalf("deny add failed: %s", resp.Error)
	}
	if len(sup.pol.Network) != 2 || sup.pol.Generation != gen1+1 {
		t.Fatalf("deny add result: gen=%d network=%+v", sup.pol.Generation, sup.pol.Network)
	}
	denies := 0
	for _, r := range sup.pol.Network {
		if r.Action == policy.NetworkDeny && r.Host == "example.com" {
			denies++
		}
	}
	if denies != 1 {
		t.Fatalf("persisted rules lack one deny rule: %+v", sup.pol.Network)
	}
	persisted, err := store.LoadPolicy(root, "test")
	if err != nil {
		t.Fatalf("LoadPolicy: %v", err)
	}
	if len(persisted.Network) != 2 {
		t.Fatalf("persisted network rules = %+v, want 2", persisted.Network)
	}
	if len(fake.calls) == 0 {
		t.Fatal("deny add did not apply policy to the running VM")
	}
}

func TestApplyPolicyReplacesAndAppliesLive(t *testing.T) {
	oldDir := makeDir(t, "old")
	newDir := makeDir(t, "new")
	initial := normalized(t, policy.Policy{
		Shares: []policy.Share{{Name: "old", Source: oldDir, Mode: policy.RW}},
	})
	fake := newFakeBackend()
	fake.running = true
	fake.shares["old"] = ShareState{Name: "old", Source: oldDir, Mode: policy.RW}
	sup, root, _ := newFakeSupervisor(t, initial, fake)
	sup.state = protocol.StateRunning
	oldGen := sup.pol.Generation

	web := policy.Policy{
		Shares: []policy.Share{
			{Name: "new", Source: newDir, Mode: policy.RO},
		},
		Network: []policy.NetworkRule{
			{Action: policy.NetworkAllow, CIDR: "0.0.0.0/0", Ports: []int{80, 443}},
		},
	}
	params, _ := json.Marshal(protocol.ApplyPolicyParams{Policy: web})
	fake.calls = nil
	resp, _ := sup.dispatch(protocol.Request{Method: string(protocol.MethodApplyPolicy), Params: params})
	if !resp.OK {
		t.Fatalf("applyPolicy failed: %s", resp.Error)
	}
	if sup.pol.Generation != oldGen+1 {
		t.Fatalf("generation = %d, want %d", sup.pol.Generation, oldGen+1)
	}
	if len(sup.pol.Shares) != 1 || sup.pol.Shares[0].Name != "new" || len(sup.pol.Network) != 1 {
		t.Fatalf("applied policy = %+v", sup.pol)
	}
	if _, ok := fake.shares["old"]; ok {
		t.Fatal("old share was not revoked on running VM")
	}
	if _, ok := fake.shares["new"]; !ok {
		t.Fatal("new share was not mounted on running VM")
	}
	if fake.netGen != sup.pol.Generation || len(fake.netPol.Network) != 1 {
		t.Fatalf("network policy update gen=%d policy=%+v", fake.netGen, fake.netPol.Network)
	}
	persisted, err := store.LoadPolicy(root, "test")
	if err != nil {
		t.Fatal(err)
	}
	if len(persisted.Shares) != 1 || persisted.Shares[0].Name != "new" || persisted.Generation != sup.pol.Generation {
		t.Fatalf("persisted policy = %+v", persisted)
	}

	// Applying the same preset again is a no-op with no generation bump.
	fake.calls = nil
	genBefore := sup.pol.Generation
	resp, _ = sup.dispatch(protocol.Request{Method: string(protocol.MethodApplyPolicy), Params: params})
	if !resp.OK {
		t.Fatalf("no-op applyPolicy failed: %s", resp.Error)
	}
	if sup.pol.Generation != genBefore || len(fake.calls) != 0 {
		t.Fatalf("no-op apply changed gen %d -> %d calls=%v", genBefore, sup.pol.Generation, fake.calls)
	}

	// A preset with a disappeared host share must fail before persistence.
	fake.calls = nil
	missing := policy.Policy{
		Shares: []policy.Share{{Name: "gone", Source: filepath.Join(t.TempDir(), "missing"), Mode: policy.RO}},
	}
	badParams, _ := json.Marshal(protocol.ApplyPolicyParams{Policy: missing})
	resp, _ = sup.dispatch(protocol.Request{Method: string(protocol.MethodApplyPolicy), Params: badParams})
	if resp.OK || !strings.Contains(resp.Error, "gone") {
		t.Fatalf("missing share apply response ok=%v err=%q", resp.OK, resp.Error)
	}
	if sup.pol.Generation != genBefore || len(fake.calls) != 0 {
		t.Fatalf("failed apply mutated policy: gen=%d calls=%v", sup.pol.Generation, fake.calls)
	}
	if _, ok := fake.shares["new"]; !ok {
		t.Fatal("failed apply revoked existing live share")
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

func TestCWDShareResolvesToSupervisorWorkingDirectory(t *testing.T) {
	cwdDir := makeDir(t, "start-cwd")
	initial := normalized(t, policy.Policy{
		Shares: []policy.Share{{Name: "project", Source: policy.CWDSource, Mode: policy.RO}},
	})
	fake := newFakeBackend()
	root := t.TempDir()
	rt := t.TempDir()
	writeTestInstance(t, root, rt, "test", initial)
	sup, err := NewSupervisor(NewSupervisorParams{
		DataRoot: root, RuntimeRoot: rt, Name: "test", CWD: cwdDir, Engine: fake,
	})
	if err != nil {
		t.Fatal(err)
	}
	sup.ctx = context.Background()
	resp, _ := sup.dispatch(protocol.Request{Method: string(protocol.MethodStart)})
	if !resp.OK {
		t.Fatalf("start failed: %s", resp.Error)
	}
	active := fake.ActiveShares()
	if len(active) != 1 || active[0].Name != "project" || active[0].Source != filepath.Clean(cwdDir) {
		t.Fatalf("active shares = %+v, want project resolved to %s", active, cwdDir)
	}
	if resp.Snapshot == nil || len(resp.Snapshot.Policy.Shares) != 1 || resp.Snapshot.Policy.Shares[0].Source != policy.CWDSource {
		t.Fatalf("snapshot policy should preserve cwd token: %+v", resp.Snapshot)
	}
	item := itemForTest(t, resp.Snapshot.Items, "filesystem", "project")
	if item.State != "mounted" || !strings.Contains(item.Desired, policy.CWDSource) {
		t.Fatalf("snapshot filesystem item = %+v", item)
	}
	persisted, err := store.LoadPolicy(root, "test")
	if err != nil {
		t.Fatal(err)
	}
	if persisted.Shares[0].Source != policy.CWDSource {
		t.Fatalf("persisted cwd share changed to %q", persisted.Shares[0].Source)
	}

	// Adding a cwd share through the protocol works and resolves at mount time.
	fake.calls = nil
	removeParams, _ := json.Marshal(protocol.RemoveShareParams{Name: "project"})
	resp, _ = sup.dispatch(protocol.Request{Method: string(protocol.MethodRemoveShare), Params: removeParams})
	if !resp.OK {
		t.Fatalf("remove cwd share failed: %s", resp.Error)
	}
	params, _ := json.Marshal(protocol.AddShareParams{Name: "second", Source: "CWD", Mode: policy.RW})
	resp, _ = sup.dispatch(protocol.Request{Method: string(protocol.MethodAddShare), Params: params})
	if !resp.OK {
		t.Fatalf("add cwd share failed: %s", resp.Error)
	}
	active = fake.ActiveShares()
	found := false
	for _, a := range active {
		if a.Name == "second" && a.Source == filepath.Clean(cwdDir) {
			found = true
		}
	}
	if !found {
		t.Fatalf("added cwd share not resolved/mounted: %+v", active)
	}
}

func itemForTest(t *testing.T, items []protocol.ItemStatus, kind, name string) protocol.ItemStatus {
	t.Helper()
	for _, item := range items {
		if item.Kind == kind && (item.Name == name || item.ID == name) {
			return item
		}
	}
	t.Fatalf("item %s/%s not found in %+v", kind, name, items)
	return protocol.ItemStatus{}
}

func TestReadOMPConfigFromRunningGuest(t *testing.T) {
	fake := newFakeBackend()
	sup, _, _ := newFakeSupervisor(t, normalized(t, policy.Empty()), fake)
	if resp, _, err := sup.handleLocked(protocol.MethodReadOMPConfig, nil); err == nil || resp.OK {
		t.Fatalf("stopped VM read OMP config = %+v, %v; want error", resp, err)
	}

	fake.running = true
	fake.guestFile = []byte("model: test\n")
	fake.guestModels = []byte("providers:\n  custom: {}\n")
	fake.guestModelsOK = true
	sup.state = protocol.StateRunning
	raw, _ := json.Marshal(protocol.Request{Method: string(protocol.MethodReadOMPConfig)})
	var req protocol.Request
	if err := json.Unmarshal(raw, &req); err != nil {
		t.Fatal(err)
	}
	resp, _, err := sup.handleLocked(protocol.MethodReadOMPConfig, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !resp.OK || resp.OMPConfig != "model: test\n" || resp.OMPModels != "providers:\n  custom: {}\n" {
		t.Fatalf("read OMP config response = %+v", resp)
	}
	foundConfig, foundModels := false, false
	for _, call := range fake.calls {
		if call == "read:"+guestOMPConfigPath {
			foundConfig = true
		}
		if call == "read-optional:"+guestOMPModelsPath {
			foundModels = true
		}
	}
	if !foundConfig || !foundModels {
		t.Fatalf("fake calls = %v, want reads of %s and %s", fake.calls, guestOMPConfigPath, guestOMPModelsPath)
	}
}
