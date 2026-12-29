package policy

import (
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"strings"
	"unicode/utf8"
)

const (
	PresetsVersion = 1
	MaxPresetName  = 32
	MaxPresetDesc  = 240
)

var presetNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)

// Preset is a named, reusable sandbox policy. Built-in presets are compiled
// into the executable; custom presets are persisted by the store.
type Preset struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	Policy      Policy `json:"policy"`
	Builtin     bool   `json:"-"`
}

var builtinPresetDefs = []Preset{
	{
		Name:        "offline",
		Description: "Default-deny sandbox: no network, USB, or filesystem grants.",
		Policy:      Empty(),
	},
	{
		Name:        "web",
		Description: "Allow outbound HTTP/HTTPS (TCP 80,443) to any IPv4 destination.",
		Policy: Policy{
			Network: []NetworkRule{
				{Action: NetworkAllow, CIDR: "0.0.0.0/0", Ports: []int{80, 443}},
			},
		},
	},
	{
		Name:        "web-public",
		Description: "Allow HTTP/HTTPS to public IPv4 addresses; deny private and loopback networks.",
		Policy: Policy{
			Network: []NetworkRule{
				{Action: NetworkAllow, CIDR: "0.0.0.0/0", Ports: []int{80, 443}},
				{Action: NetworkDeny, CIDR: "10.0.0.0/8", Ports: []int{80, 443}},
				{Action: NetworkDeny, CIDR: "172.16.0.0/12", Ports: []int{80, 443}},
				{Action: NetworkDeny, CIDR: "192.168.0.0/16", Ports: []int{80, 443}},
				{Action: NetworkDeny, CIDR: "127.0.0.0/8", Ports: []int{80, 443}},
			},
		},
	},
	{
		Name:        "dev",
		Description: "Allow outbound SSH, HTTP, and HTTPS (TCP 22,80,443) to any IPv4 destination.",
		Policy: Policy{
			Network: []NetworkRule{
				{Action: NetworkAllow, CIDR: "0.0.0.0/0", Ports: []int{22, 80, 443}},
			},
		},
	},
}

// BuiltinPresets returns fresh copies of the policies compiled into the
// binary. Their order is stable and is also used by selectors.
func BuiltinPresets() []Preset {
	out := make([]Preset, 0, len(builtinPresetDefs))
	for _, def := range builtinPresetDefs {
		p, err := NormalizePreset(def)
		if err != nil {
			panic("invalid built-in policy preset " + def.Name + ": " + err.Error())
		}
		p.Builtin = true
		out = append(out, p)
	}
	return out
}

func IsBuiltinPresetName(name string) bool {
	name = strings.ToLower(strings.TrimSpace(name))
	for _, def := range builtinPresetDefs {
		if def.Name == name {
			return true
		}
	}
	return false
}

// NormalizePreset validates and canonicalizes a preset. Preset policies are
// templates: their generation is always zero until applied to an instance.
// Share sources are validated for syntax here, and for existence when applied.
func NormalizePreset(p Preset) (Preset, error) {
	p.Name = strings.ToLower(strings.TrimSpace(p.Name))
	if !presetNameRe.MatchString(p.Name) {
		return p, fmt.Errorf("invalid preset name %q (use [a-z0-9][a-z0-9_-]{0,31})", p.Name)
	}
	p.Description = strings.TrimSpace(p.Description)
	p.Description = strings.Join(strings.Fields(p.Description), " ")
	if !utf8.ValidString(p.Description) {
		return p, errors.New("preset description is not valid UTF-8")
	}
	if utf8.RuneCountInString(p.Description) > MaxPresetDesc {
		return p, fmt.Errorf("preset description exceeds %d characters", MaxPresetDesc)
	}
	if p.Policy.Version == 0 {
		p.Policy.Version = PolicyVersion
	}
	n, err := Normalize(p.Policy)
	if err != nil {
		return p, err
	}
	n.Generation = 0
	p.Policy = n
	return p, nil
}

// PreparePolicyForApply canonicalizes a policy for an instance: every share
// source must currently resolve to an existing directory and is canonicalized.
// The returned policy has generation zero.
func PreparePolicyForApply(p Policy) (Policy, error) {
	n, err := Normalize(p)
	if err != nil {
		return Policy{}, err
	}
	for i := range n.Shares {
		canon, err := ValidateNewShareSource(n.Shares[i].Source)
		if err != nil {
			return Policy{}, fmt.Errorf("share %q: %w", n.Shares[i].Name, err)
		}
		n.Shares[i].Source = canon
		n.Shares[i].ID = "fs-" + shortHash(n.Shares[i].Name+"\x00"+canon)
	}
	n, err = Normalize(n)
	if err != nil {
		return Policy{}, err
	}
	n.Generation = 0
	return n, nil
}

// SamePolicy compares policies by desired content, ignoring generation.
func SamePolicy(a, b Policy) bool {
	a = a.Clone()
	b = b.Clone()
	a.Generation = 0
	b.Generation = 0
	if a.Shares == nil {
		a.Shares = []Share{}
	}
	if b.Shares == nil {
		b.Shares = []Share{}
	}
	if a.Network == nil {
		a.Network = []NetworkRule{}
	}
	if b.Network == nil {
		b.Network = []NetworkRule{}
	}
	if a.USB == nil {
		a.USB = []USBRule{}
	}
	if b.USB == nil {
		b.USB = []USBRule{}
	}
	if a.PortForwards == nil {
		a.PortForwards = []PortForward{}
	}
	if b.PortForwards == nil {
		b.PortForwards = []PortForward{}
	}
	return reflect.DeepEqual(a, b)
}

// ReplacePolicy prepares desired as a complete desired policy, preserving the
// current generation when unchanged and incrementing it on a real change.
func ReplacePolicy(current, desired Policy) (Policy, bool, error) {
	target, err := PreparePolicyForApply(desired)
	if err != nil {
		return current, false, err
	}
	if SamePolicy(current, target) {
		return current, false, nil
	}
	target.Generation = current.Generation + 1
	return target, true, nil
}
