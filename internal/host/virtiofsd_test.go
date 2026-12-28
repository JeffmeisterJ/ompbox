package host

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestVirtiofsdIDMapArgsMapCurrentIdentity(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"newuidmap", "newgidmap"} {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir)
	got := virtiofsdIDMapArgs(1234, 5678)
	want := []string{"--uid-map", ":1234:1234:1:", "--gid-map", ":5678:5678:1:"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("id map args = %#v, want %#v", got, want)
	}
}

func TestVirtiofsdCommandUsesAvailableAppArmorProfile(t *testing.T) {
	dir := t.TempDir()
	aaExec := filepath.Join(dir, "aa-exec")
	if err := os.WriteFile(aaExec, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	cmd := virtiofsdCommand("/opt/virtiofsd", []string{"--shared-dir", "/tmp"})
	want := []string{aaExec, "-p", "virtiofsd", "--", "/opt/virtiofsd", "--shared-dir", "/tmp"}
	if !reflect.DeepEqual(cmd.Args, want) {
		t.Fatalf("command args = %#v, want %#v", cmd.Args, want)
	}
}

func TestVirtiofsdCommandFallsBackWithoutAppArmor(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	cmd := virtiofsdCommand("/opt/virtiofsd", []string{"--shared-dir", "/tmp"})
	want := []string{"/opt/virtiofsd", "--shared-dir", "/tmp"}
	if !reflect.DeepEqual(cmd.Args, want) {
		t.Fatalf("command args = %#v, want %#v", cmd.Args, want)
	}
}
