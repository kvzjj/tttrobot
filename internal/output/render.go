package output

import (
	"fmt"
	"mdnsmap/internal/mdns"
	"sort"
	"strings"
)

func RenderText(res mdns.ScanResults) string {
	var b strings.Builder
	b.WriteString("services:\n")

	assets := make([]mdns.ServiceAsset, 0, len(res.Assets))
	assets = append(assets, res.Assets...)

	sort.Slice(assets, func(i, j int) bool {
		ai, aj := assets[i], assets[j]
		if ai.Service != aj.Service {
			return ai.Service < aj.Service
		}
		if ai.Port != aj.Port {
			return ai.Port < aj.Port
		}
		if ai.Proto != aj.Proto {
			return ai.Proto < aj.Proto
		}
		if ai.IPv4 != aj.IPv4 {
			return ai.IPv4 < aj.IPv4
		}
		return ai.Instance < aj.Instance
	})

	var lastHeader string
	for _, a := range assets {
		header := renderHeader(a)
		if header != lastHeader {
			if lastHeader != "" {
				b.WriteString("\n")
			}
			b.WriteString(header)
			b.WriteString("\n")
			lastHeader = header
		} else {
			b.WriteString("\n")
		}

		name := a.Name
		if name == "" {
			name = a.Instance
		}
		b.WriteString("Name=")
		b.WriteString(name)
		b.WriteString("\n")
		if a.IPv4 != "" {
			b.WriteString("IPv4=")
			b.WriteString(a.IPv4)
			b.WriteString("\n")
		}
		if a.IPv6 != "" {
			b.WriteString("IPv6=")
			b.WriteString(a.IPv6)
			b.WriteString("\n")
		}
		if a.Hostname != "" {
			b.WriteString("Hostname=")
			b.WriteString(a.Hostname)
			b.WriteString("\n")
		}
		if a.TTL > 0 {
			b.WriteString(fmt.Sprintf("TTL=%d\n", a.TTL))
		}

		// Render banner fields in stable order.
		renderBanner(&b, a)
	}

	b.WriteString("answers:\n")
	b.WriteString("PTR:\n")
	for _, t := range res.PTRServiceTypes {
		b.WriteString(" ")
		b.WriteString(t)
		b.WriteString("\n")
	}

	return b.String()
}

func renderHeader(a mdns.ServiceAsset) string {
	if a.Service == "device-info" {
		return "device-info:"
	}
	proto := a.Proto
	if proto == "" {
		proto = "tcp"
	}
	if a.Port <= 0 {
		return fmt.Sprintf("%s %s:", proto, a.Service)
	}
	return fmt.Sprintf("%d/%s %s:", a.Port, proto, a.Service)
}

func renderBanner(b *strings.Builder, a mdns.ServiceAsset) {
	if len(a.Banner) == 0 {
		return
	}

	// Special-case: qdiscover often expects the "accessType=...,accessPort=...,model=..." line.
	if a.Service == "qdiscover" {
		accessType := mdns.GetBannerCI(a.Banner, "accessType")
		accessPort := mdns.GetBannerCI(a.Banner, "accessPort")
		model := mdns.GetBannerCI(a.Banner, "model")
		displayModel := mdns.GetBannerCI(a.Banner, "displayModel")
		fwVer := mdns.GetBannerCI(a.Banner, "fwVer")
		fwBuildNum := mdns.GetBannerCI(a.Banner, "fwBuildNum")
		if accessType != "" || model != "" || displayModel != "" || fwVer != "" || fwBuildNum != "" {
			// Only include pairs that exist to avoid empty fields.
			parts := []string{}
			if accessType != "" {
				parts = append(parts, "accessType="+accessType)
			}
			if accessPort != "" {
				parts = append(parts, "accessPort="+accessPort)
			}
			if model != "" {
				parts = append(parts, "model="+model)
			}
			if displayModel != "" {
				parts = append(parts, "displayModel="+displayModel)
			}
			if fwVer != "" {
				parts = append(parts, "fwVer="+fwVer)
			}
			if fwBuildNum != "" {
				parts = append(parts, "fwBuildNum="+fwBuildNum)
			}
			if len(parts) > 0 {
				b.WriteString(strings.Join(parts, ","))
				b.WriteString("\n")
			}
		}
	}

	// Generic key=value lines (excluding Name/Hostname to avoid duplicates).
	keys := make([]string, 0, len(a.Banner))
	for k := range a.Banner {
		lk := strings.ToLower(k)
		switch lk {
		case "name", "hostname":
			continue
		}
		// For qdiscover, we already emitted a merged access line; avoid duplicate sub-fields.
		if a.Service == "qdiscover" {
			switch lk {
			case "accesstype", "accessport", "model", "displaymodel", "fwver", "fwbuildnum":
				continue
			}
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		b.WriteString(k)
		b.WriteString("=")
		b.WriteString(a.Banner[k])
		b.WriteString("\n")
	}
}

