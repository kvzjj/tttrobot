package mdns

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/miekg/dns"
)

type Scanner struct {
	cfg    ScannerConfig
	client *dns.Client
}

func NewScanner(cfg ScannerConfig) *Scanner {
	cfg.init()
	return &Scanner{
		cfg: cfg,
		client: &dns.Client{
			Net:     "udp",
			Timeout: cfg.Timeout,
		},
	}
}

func (s *Scanner) Scan(ctx context.Context, ips []net.IP, workers int) ScanResults {
	if workers <= 0 {
		workers = 1
	}

	type ipJob struct {
		ip net.IP
	}

	jobs := make(chan ipJob)
	var wg sync.WaitGroup

	var mu sync.Mutex
	out := ScanResults{}
	seenPTR := make(map[string]struct{})

	workerFn := func() {
		defer wg.Done()
		for job := range jobs {
			if ctx.Err() != nil {
				return
			}
			assets, ptrTypes := s.scanIP(ctx, job.ip)

			mu.Lock()
			out.Assets = append(out.Assets, assets...)
			for _, t := range ptrTypes {
				seenPTR[t] = struct{}{}
			}
			mu.Unlock()
		}
	}

	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go workerFn()
	}

	for _, ip := range ips {
		select {
		case <-ctx.Done():
			break
		case jobs <- ipJob{ip: ip}:
		}
	}
	close(jobs)
	wg.Wait()

	out.PTRServiceTypes = make([]string, 0, len(seenPTR))
	for t := range seenPTR {
		out.PTRServiceTypes = append(out.PTRServiceTypes, t)
	}
	sort.Strings(out.PTRServiceTypes)

	return out
}

func (s *Scanner) scanIP(ctx context.Context, ip net.IP) ([]ServiceAsset, []string) {
	ip4 := ip.To4()
	if ip4 == nil {
		return nil, nil
	}
	ipStr := ip4.String()
	addr := net.JoinHostPort(ipStr, strconv.Itoa(s.cfg.MdnsPort))

	var (
		assets []ServiceAsset
		ptrSet map[string]struct{}
	)

	ptrSet = map[string]struct{}{}

	for _, st := range s.cfg.services {
		if ctx.Err() != nil {
			return assets, keys(ptrSet)
		}

		instances, _ := s.queryPTR(ctx, addr, st.Type)
		if len(instances) == 0 {
			continue
		}
		ptrSet[TrimDot(st.Type)] = struct{}{}

		limit := s.cfg.MaxInstancesPerServiceType
		if limit > len(instances) {
			limit = len(instances)
		}
		instances = instances[:limit]

		for _, inst := range instances {
			hostname, port, ttl, srvTargets := s.resolveSRVAndTarget(ctx, addr, inst)
			if srvTargets != nil {
				// For the same instance, multiple SRV targets/ports might exist.
				// We will still output each port entry separately to meet "ip+port" requirement.
			} else {
				_ = srvTargets
			}

			// SRV resolution already yields list; we use it below.
			_ = hostname
			for _, srv := range srvTargets {
				if _, ok := s.cfg.PortFilter[srv.Port]; len(s.cfg.PortFilter) > 0 && !ok {
					continue
				}

				txt, _ := s.queryTXT(ctx, addr, inst)
				banner := ParseTXT(txt)

				name := GetBannerCI(banner, "Name")
				if name == "" {
					name = FirstLabel(inst)
				}
				hostOut := GetBannerCI(banner, "Hostname")
				if hostOut == "" {
					hostOut = HostnameFromSRVTarget(srv.Target)
					if hostOut == "" {
						hostOut = FirstLabel(inst)
					}
				}

				// 补充 IPv6：根据 SRV 的 target 反查 AAAA（示例里包含 link-local IPv6）。
				ipv6 := ""
				if strings.Contains(hostOut, ".local") {
					ipv6, _ = s.queryAAAA(ctx, addr, srv.Target)
				}

				asset := ServiceAsset{
					IP:        ip4,
					IPv4:      ipStr,
					IPv6:      ipv6,
					Port:      srv.Port,
					Proto:     st.Proto,
					Service:   st.Label,
					Hostname:  hostOut,
					Name:      name,
					TTL:       srv.TTL,
					Banner:    banner,
					Instance:  TrimDot(inst),
					ServiceDN: TrimDot(st.Type),
				}
				assets = append(assets, asset)
			}

			// Avoid unused vars for legacy placeholders.
			_ = port
			_ = ttl
			_ = hostname
		}
	}

	return assets, keys(ptrSet)
}

type srvEntry struct {
	Target string
	Port   int
	TTL    uint32
}

func (s *Scanner) resolveSRVAndTarget(ctx context.Context, addr string, inst string) (hostname string, port int, ttl uint32, srvTargets []srvEntry) {
	srvTargets, _ = s.querySRV(ctx, addr, inst)
	if len(srvTargets) > 0 {
		hostname = HostnameFromSRVTarget(srvTargets[0].Target)
		port = srvTargets[0].Port
		ttl = srvTargets[0].TTL
	}
	return hostname, port, ttl, srvTargets
}

func (s *Scanner) queryPTR(ctx context.Context, addr, serviceType string) ([]string, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	msg := new(dns.Msg)
	msg.Id = randomID()
	msg.RecursionDesired = false
	msg.SetQuestion(serviceType, dns.TypePTR)

	resp, _, err := s.client.Exchange(msg, addr)
	if err != nil {
		return nil, err
	}

	var out []string
	for _, rr := range resp.Answer {
		p, ok := rr.(*dns.PTR)
		if !ok {
			continue
		}
		out = append(out, p.Ptr)
	}
	// stable order for same responder
	sort.Strings(out)
	return uniqStrings(out), nil
}

func (s *Scanner) querySRV(ctx context.Context, addr, instanceFQDN string) ([]srvEntry, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	msg := new(dns.Msg)
	msg.Id = randomID()
	msg.RecursionDesired = false
	msg.SetQuestion(instanceFQDN, dns.TypeSRV)

	resp, _, err := s.client.Exchange(msg, addr)
	if err != nil {
		return nil, err
	}

	var out []srvEntry
	for _, rr := range resp.Answer {
		srv, ok := rr.(*dns.SRV)
		if !ok {
			continue
		}
		out = append(out, srvEntry{
			Target: srv.Target,
			Port:   int(srv.Port),
			TTL:    srv.Hdr.Ttl,
		})
	}
	return out, nil
}

func (s *Scanner) queryTXT(ctx context.Context, addr, instanceFQDN string) ([]string, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	msg := new(dns.Msg)
	msg.Id = randomID()
	msg.RecursionDesired = false
	msg.SetQuestion(instanceFQDN, dns.TypeTXT)

	resp, _, err := s.client.Exchange(msg, addr)
	if err != nil {
		return nil, err
	}

	for _, rr := range resp.Answer {
		t, ok := rr.(*dns.TXT)
		if !ok {
			continue
		}
		return t.Txt, nil
	}
	return nil, fmt.Errorf("no TXT")
}

func (s *Scanner) queryAAAA(ctx context.Context, addr, hostname string) (string, error) {
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	qname := hostname
	qname = strings.TrimSpace(qname)
	if qname == "" {
		return "", fmt.Errorf("empty hostname")
	}
	if !strings.HasSuffix(qname, ".") {
		qname = qname + "."
	}

	msg := new(dns.Msg)
	msg.Id = randomID()
	msg.RecursionDesired = false
	msg.SetQuestion(qname, dns.TypeAAAA)

	resp, _, err := s.client.Exchange(msg, addr)
	if err != nil {
		return "", err
	}

	for _, rr := range resp.Answer {
		aaaa, ok := rr.(*dns.AAAA)
		if !ok {
			continue
		}
		if aaaa.AAAA != nil {
			return aaaa.AAAA.String(), nil
		}
	}

	return "", fmt.Errorf("no AAAA")
}

func randomID() uint16 {
	var b [2]byte
	_, _ = rand.Read(b[:])
	return binary.BigEndian.Uint16(b[:])
}

func keys(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func uniqStrings(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	var out []string
	for _, s := range in {
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

// Ensure we always use fully-qualified DNS names with trailing dot.
func fqdnName(s string) string {
	s = strings.TrimSpace(s)
	if strings.HasSuffix(s, ".") {
		return s
	}
	return s + "."
}

