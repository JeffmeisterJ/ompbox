package protocol

import (
	"encoding/json"
	"time"

	"ompbox/internal/policy"
)

const (
	StateStopped  = "stopped"
	StateStarting = "starting"
	StateRunning  = "running"
	StateStopping = "stopping"
	StateFailed   = "failed"
)

type InstanceSpec struct {
	Name             string    `json:"name"`
	MemoryMiB        int       `json:"memory_mib"`
	VCPUs            int       `json:"vcpus"`
	DiskGiB          int       `json:"disk_gib"`
	BaseImage        string    `json:"base_image"`
	OMPConfigProfile string    `json:"omp_config_profile,omitempty"`
	CreatedAt        time.Time `json:"created_at"`
}

type Event struct {
	Time    time.Time `json:"time"`
	Level   string    `json:"level"`
	Message string    `json:"message"`
}

type ItemStatus struct {
	Kind    string `json:"kind"` // filesystem, network, port_forward, usb
	ID      string `json:"id"`
	Name    string `json:"name,omitempty"`
	Desired string `json:"desired,omitempty"`
	Actual  string `json:"actual,omitempty"`
	State   string `json:"state"` // mounted, pending, revoking, failed, active, allowed, attached, etc.
	Error   string `json:"error,omitempty"`
	Flows   int    `json:"flows,omitempty"`
}

type USBDevice struct {
	// Present is false for an authorized rule whose device is currently absent.
	Present       bool     `json:"present"`
	PresentRule   bool     `json:"present_rule"` // authorized rule's device is absent
	Port          string   `json:"port"`
	RuleID        string   `json:"rule_id,omitempty"`
	RuleIDs       []string `json:"rule_ids,omitempty"`
	Vendor        string   `json:"vendor"`
	Product       string   `json:"product"`
	Serial        string   `json:"serial,omitempty"`
	ProductName   string   `json:"product_name,omitempty"`
	Manufacturer  string   `json:"manufacturer,omitempty"`
	Bus           int      `json:"bus,omitempty"`
	Dev           int      `json:"dev,omitempty"`
	HID           bool     `json:"hid"`
	Storage       bool     `json:"storage"`
	Mounted       bool     `json:"mounted_storage"`
	Authorized    bool     `json:"authorized"`
	Attached      bool     `json:"attached"`
	State         string   `json:"state"`
	Error         string   `json:"error,omitempty"`
	DevicePath    string   `json:"device_path,omitempty"`
	AttachedRules []string `json:"attached_rules,omitempty"`
}

type Snapshot struct {
	Instance       InstanceSpec  `json:"instance"`
	VMState        string        `json:"vm_state"`
	SupervisorPID  int           `json:"supervisor_pid"`
	QemuPID        int           `json:"qemu_pid,omitempty"`
	UptimeSeconds  int64         `json:"uptime_seconds"`
	Generation     uint64        `json:"generation"`
	Policy         policy.Policy `json:"policy"`
	Items          []ItemStatus  `json:"items"`
	USBDevices     []USBDevice   `json:"usb_devices"`
	Events         []Event       `json:"events"`
	Error          string        `json:"error,omitempty"`
	Reconciled     bool          `json:"reconciled"`
	RuntimeDir     string        `json:"runtime_dir"`
	InstanceDir    string        `json:"instance_dir"`
	QMPPath        string        `json:"qmp_path"`
	ControlPath    string        `json:"control_path"`
	ActiveFlows    int           `json:"active_flows"`
	LastMutationAt *time.Time    `json:"last_mutation_at,omitempty"`
}

type Request struct {
	Method string          `json:"method"`
	Params json.RawMessage `json:"params,omitempty"`
}

type Response struct {
	OK        bool      `json:"ok"`
	Error     string    `json:"error,omitempty"`
	Snapshot  *Snapshot `json:"snapshot,omitempty"`
	OMPConfig string    `json:"omp_config,omitempty"`
	OMPModels string    `json:"omp_models,omitempty"`
}

type AddShareParams struct {
	Name   string      `json:"name"`
	Source string      `json:"source"`
	Mode   policy.Mode `json:"mode"`
}

type RemoveShareParams struct {
	Name string `json:"name"`
}

type SetShareModeParams struct {
	Name string      `json:"name"`
	Mode policy.Mode `json:"mode"`
}

type AddNetworkRuleParams struct {
	Action     policy.NetworkAction `json:"action,omitempty"`
	Host       string               `json:"host,omitempty"`
	CIDR       string               `json:"cidr,omitempty"`
	Ports      []int                `json:"ports,omitempty"`
	PortRanges []policy.PortRange   `json:"port_ranges,omitempty"`
}

type RemoveNetworkRuleParams struct {
	ID string `json:"id"`
}

type UpdateNetworkRuleParams struct {
	ID         string               `json:"id"`
	Action     policy.NetworkAction `json:"action,omitempty"`
	Host       string               `json:"host,omitempty"`
	CIDR       string               `json:"cidr,omitempty"`
	Ports      []int                `json:"ports,omitempty"`
	PortRanges []policy.PortRange   `json:"port_ranges,omitempty"`
}

type ApplyPolicyParams struct {
	Policy policy.Policy `json:"policy"`
}

type AddPortForwardParams struct {
	HostPort     int    `json:"host_port"`
	GuestAddress string `json:"guest_address,omitempty"`
	GuestPort    int    `json:"guest_port"`
}

type UpdatePortForwardParams struct {
	ID           string `json:"id"`
	HostPort     int    `json:"host_port"`
	GuestAddress string `json:"guest_address,omitempty"`
	GuestPort    int    `json:"guest_port"`
}

type RemovePortForwardParams struct {
	ID string `json:"id"`
}

type USBSelector struct {
	Vendor  string `json:"vendor"`
	Product string `json:"product"`
	Serial  string `json:"serial,omitempty"`
	Port    string `json:"port,omitempty"`
}

type Method string

const (
	MethodSnapshot          Method = "snapshot"
	MethodReadOMPConfig     Method = "readOmpConfig"
	MethodStart             Method = "start"
	MethodStop              Method = "stop"
	MethodAddShare          Method = "addShare"
	MethodRemoveShare       Method = "removeShare"
	MethodSetShareMode      Method = "setShareMode"
	MethodAddNetworkRule    Method = "addNetworkRule"
	MethodUpdateNetworkRule Method = "updateNetworkRule"
	MethodRemoveNetRule     Method = "removeNetworkRule"
	MethodAddPortForward    Method = "addPortForward"
	MethodUpdatePortForward Method = "updatePortForward"
	MethodRemovePortForward Method = "removePortForward"
	MethodApplyPolicy       Method = "applyPolicy"
	MethodAuthorizeUSB      Method = "authorizeUsb"
	MethodRevokeUSB         Method = "revokeUsb"
	MethodScanUSB           Method = "scanUsb"
	MethodDestroy           Method = "destroy"
)
