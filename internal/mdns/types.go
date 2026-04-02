package mdns

import (
	"net"
	"sort"
	"strings"
	"time"
)

type ServiceType struct {
	// Service DNS-SD type, e.g. "_http._tcp.local."
	Type string
	// Output label, e.g. "http"
	Label string
	Proto string // tcp/udp
	PortHints []int
}

type ScannerConfig struct {
	MdnsPort int
	Timeout  time.Duration

	// PortFilter is used to filter SRV answers by the SRV port.
	PortFilter map[int]struct{}

	// MaxInstancesPerServiceType caps how many instance names we will resolve per IP/service-type.
	MaxInstancesPerServiceType int

	services []ServiceType
}

type ServiceAsset struct {
	IP        net.IP
	IPv4      string
	IPv6      string
	Port      int
	Proto     string
	Service   string // e.g. "http", "smb"
	Hostname  string // x.local
	Name      string
	TTL       uint32
	Banner    map[string]string
	Instance  string
	ServiceDN string // full service dns-sd type queried
}

type ScanResults struct {
	Assets []ServiceAsset
	// PTRServiceTypes is the set of service-types that produced at least one instance.
	PTRServiceTypes []string
}

func (a *ServiceAsset) CanonicalServiceKey() string {
	if a.IPv4 != "" {
		return strings.TrimSuffix(a.ServiceDN, ".local.") + "|" + a.IPv4 + "|" + a.Hostname + "|" + a.Instance
	}
	return a.ServiceDN
}

func defaultServiceTypes() []ServiceType {
	// 说明：
	// 1) 端口->服务类型只是常见映射，用于提高发现率；最终仍以 SRV 的 port 过滤。
	// 2) 这里覆盖你给的示例端口：9, 445, 548, 5000。
	return []ServiceType{
		{Type: "_workstation._tcp.local.", Label: "workstation", Proto: "tcp", PortHints: []int{9}},
		{Type: "_smb._tcp.local.", Label: "smb", Proto: "tcp", PortHints: []int{445}},
		{Type: "_afpovertcp._tcp.local.", Label: "afpovertcp", Proto: "tcp", PortHints: []int{548}},
		{Type: "_http._tcp.local.", Label: "http", Proto: "tcp", PortHints: []int{80, 443, 5000}},
		{Type: "_qdiscover._tcp.local.", Label: "qdiscover", Proto: "tcp", PortHints: []int{5000}},
		{Type: "_device-info._tcp.local.", Label: "device-info", Proto: "tcp", PortHints: []int{5000, 548, 80}},
	}
}

func (c *ScannerConfig) init() {
	if c.MdnsPort == 0 {
		c.MdnsPort = 5353
	}
	if c.Timeout == 0 {
		c.Timeout = 2 * time.Second
	}
	if c.MaxInstancesPerServiceType <= 0 {
		c.MaxInstancesPerServiceType = 50
	}
	if c.PortFilter == nil {
		c.PortFilter = map[int]struct{}{}
	}
	// 根据用户端口范围裁剪服务类型：只保留可能命中的 service-types。
	// 如果用户端口范围比较窄，这能显著减少查询量。
	var selected []ServiceType
	ports := c.PortFilter
	for _, st := range defaultServiceTypes() {
		ok := false
		for _, p := range st.PortHints {
			if _, hit := ports[p]; hit {
				ok = true
				break
			}
		}
		if ok {
			selected = append(selected, st)
		}
	}
	// 若裁剪后为空（端口不在常见映射中），退化为全量常见类型，让程序仍能工作。
	if len(selected) == 0 {
		selected = defaultServiceTypes()
	}
	// 稳定输出：按 type 字符串排序
	sort.Slice(selected, func(i, j int) bool { return selected[i].Type < selected[j].Type })
	c.services = selected
}

