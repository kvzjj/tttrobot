package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"time"

	"mdnsmap/internal/mdns"
	"mdnsmap/internal/netutil"
	"mdnsmap/internal/output"
)

func main() {
	var (
		cidr      string
		portRange string
		timeout   time.Duration
		workers   int
		mdnsPort  int
	)

	flag.StringVar(&cidr, "cidr", "", "目标 IP 网段（仅 IPv4）：如 192.168.3.0/24")
	flag.StringVar(&portRange, "ports", "9-548", "端口范围：如 9-548")
	flag.DurationVar(&timeout, "timeout", 2*time.Second, "每次 DNS 查询超时")
	flag.IntVar(&workers, "workers", 20, "并发扫描主机数")
	flag.IntVar(&mdnsPort, "mdns-port", 5353, "mDNS/DNS-SD 查询端口（通常 5353）")
	flag.Parse()

	if cidr == "" {
		fmt.Fprintln(os.Stderr, "缺少参数：--cidr")
		os.Exit(2)
	}

	ports, err := netutil.ParsePortRange(portRange)
	if err != nil {
		fmt.Fprintln(os.Stderr, "端口范围解析失败：", err)
		os.Exit(2)
	}
	ipList, err := netutil.EnumerateIPv4(cidr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "CIDR 解析失败：", err)
		os.Exit(2)
	}

	ctx := context.Background()

	scanner := mdns.NewScanner(mdns.ScannerConfig{
		MdnsPort: mdnsPort,
		Timeout:  timeout,
		// 端口范围只用于过滤 SRV 的端口，服务类型映射由 mdns 包内的常见类型决定。
		PortFilter: netutil.IntSliceToSet(ports),
		// 控制输出规模，避免异常大返回导致内存爆炸
		MaxInstancesPerServiceType: 50,
	})

	results := scanner.Scan(ctx, ipList, workers)

	fmt.Println(output.RenderText(results))
}

