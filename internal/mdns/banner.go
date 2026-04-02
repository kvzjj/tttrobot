package mdns

import (
	"strings"
)

// ParseTXT parses DNS-SD TXT record strings into a key-value map.
//
// DNS-SD often encodes one entry per string like:
// - "key=value"
// - "path=/"
// - sometimes multiple key=value pairs in one string, separated by commas:
//   "accessType=https,accessPort=86,model=TS-X64,fwVer=5.2.9"
func ParseTXT(txtStrings []string) map[string]string {
	out := make(map[string]string)
	rawCount := 0

	for _, s := range txtStrings {
		rawCount++
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}

		// Split on commas to support multiple key=value pairs in one string.
		parts := strings.Split(s, ",")
		for _, p := range parts {
			p = strings.TrimSpace(p)
			if p == "" {
				continue
			}
			kv := strings.SplitN(p, "=", 2)
			if len(kv) != 2 {
				// Keep unknown raw TXT entries for debugging/coverage.
				// Use stable keys so renderer can still show something.
				// (We don't know a proper key here.)
				if _, ok := out["raw"]; !ok {
					out["raw"] = p
				} else {
					// Append to keep all info if needed.
					out["raw"] = out["raw"] + ";" + p
				}
				continue
			}
			key := strings.TrimSpace(kv[0])
			val := strings.TrimSpace(kv[1])
			if key == "" {
				continue
			}
			out[key] = val
		}
	}

	_ = rawCount
	return out
}

func TrimDot(s string) string {
	return strings.TrimSuffix(s, ".")
}

// FirstLabel tries to extract the instance label from an mDNS instance FQDN.
// Example inputs:
// - "slw-nas._http._tcp.local." -> "slw-nas"
// - "slw-nas(AFP)._afpovertcp._tcp.local." -> "slw-nas(AFP)"
func FirstLabel(instanceFQDN string) string {
	x := TrimDot(instanceFQDN)
	parts := strings.Split(x, ".")
	if len(parts) == 0 {
		return instanceFQDN
	}
	return parts[0]
}

// HostnameFromSRVTarget converts SRV target to the expected "x.local" form.
func HostnameFromSRVTarget(target string) string {
	x := TrimDot(target)
	// Keep as-is, but remove possible trailing ".local" dot issues are already handled by TrimDot.
	return x
}

// GetBannerCI returns the value for key in a case-insensitive way.
// If multiple variants exist, the first encountered one is returned.
func GetBannerCI(b map[string]string, key string) string {
	if b == nil || key == "" {
		return ""
	}
	if v, ok := b[key]; ok {
		return v
	}
	lk := strings.ToLower(key)
	for k, v := range b {
		if strings.ToLower(k) == lk {
			return v
		}
	}
	return ""
}

