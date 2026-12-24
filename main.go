package main

import (
	"fmt"
	"log"
	"net"
)

func parseAddr(addrs []net.Addr) (ipv4 string, ipv6 []string, mask string) {

	for _, addr := range addrs {
		ip, ipNet, err := net.ParseCIDR(addr.String())
		if err != nil {
			continue
		}
		ip4 := ip.To4()

		if ip4 != nil {
			ipv4 = ip4.String()
			mask = net.IP(ipNet.Mask).String()
		} else {
			ipv6 = append(ipv6, ip.String())
		}
	}
	return ipv4, ipv6, mask
}

func main() {

	//interfaces
	interfaces, err := net.Interfaces()
	if err != nil {
		log.Fatalf("Could not get the interface list: %v", err)
	}

	//exclude local 127.0.0.1
	for _, iface := range interfaces {
		if iface.Flags&net.FlagLoopback != 0 {
			continue
		}

		//[fe80::1879:fcaf:43df:36d6/64 192.168.0.225/24]
		addrs, err := iface.Addrs()
		if err != nil {
			log.Printf("%s: could not get adresses: %v", iface.Name, err)
			continue
		}

		ipv4, ipv6, mask := parseAddr(addrs)
		if ipv4 == "" {
			continue
		}
		fmt.Printf("\n%s [%s]\n", iface.Name, iface.Flags)
		fmt.Printf("IPv4: %s\nIPv6: %v\nMask: %s\n", ipv4, ipv6, mask)
	}
}
