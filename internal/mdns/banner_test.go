package mdns

import "testing"

func TestParseTXTCommaKV(t *testing.T) {
	in := []string{
		"accessType=https,accessPort=86,model=TS-X64,displayModel=TS-464C,fwVer=5.2.9,fwBuildNum=20260214",
		"path=/",
		"Name=slw-nas",
		"Hostname=slw-nas.local",
	}
	out := ParseTXT(in)
	if out["accessType"] != "https" {
		t.Fatalf("accessType mismatch: %q", out["accessType"])
	}
	if out["accessPort"] != "86" {
		t.Fatalf("accessPort mismatch: %q", out["accessPort"])
	}
	if out["model"] != "TS-X64" {
		t.Fatalf("model mismatch: %q", out["model"])
	}
	if out["displayModel"] != "TS-464C" {
		t.Fatalf("displayModel mismatch: %q", out["displayModel"])
	}
	if out["fwVer"] != "5.2.9" {
		t.Fatalf("fwVer mismatch: %q", out["fwVer"])
	}
	if out["fwBuildNum"] != "20260214" {
		t.Fatalf("fwBuildNum mismatch: %q", out["fwBuildNum"])
	}
	if out["path"] != "/" {
		t.Fatalf("path mismatch: %q", out["path"])
	}
}

