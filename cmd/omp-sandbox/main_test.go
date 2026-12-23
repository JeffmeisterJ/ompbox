package main

import (
	"testing"

	"omp-sandbox/internal/policy"
)

func TestWorkspaceDir(t *testing.T) {
	p := policy.Policy{Shares: []policy.Share{
		{Name: "alpha"}, {Name: "beta"},
	}}
	if got, err := workspaceDir(p, ""); err != nil || got != "$HOME" {
		t.Fatalf("multiple shares no workspace = %q, %v; want $HOME", got, err)
	}
	if got, err := workspaceDir(p, "beta"); err != nil || got != "/mnt/omp/beta" {
		t.Fatalf("named workspace = %q, %v", got, err)
	}
	if _, err := workspaceDir(p, "missing"); err == nil {
		t.Fatal("missing workspace did not fail before SSH")
	}
	single := policy.Policy{Shares: []policy.Share{{Name: "only"}}}
	if got, err := workspaceDir(single, ""); err != nil || got != "/mnt/omp/only" {
		t.Fatalf("single share = %q, %v", got, err)
	}
	if got, err := workspaceDir(policy.Policy{}, ""); err != nil || got != "$HOME" {
		t.Fatalf("no shares = %q, %v", got, err)
	}
}
