package main

import (
	"fmt"
	"log"
	"net"
)

func toIPv4(cidr string) (string, string) {
	_, ipNet, err := net.ParseCIDR(cidr)
	if err != nil {
		return "", ""
	}

	ipv4 := ipNet.IP.To4()
	mask := net.IP(ipNet.Mask)

	if ipv4 != nil {
		return ipv4.String(), mask.String()
	}
	return "", ""
}

func main() {
	interfaces, err := net.Interfaces()
	if err != nil {
		log.Fatalf("Could not get the interface list: %v", err)
	}

	for _, iface := range interfaces {
		if iface.Flags&net.FlagLoopback != 0 {
			continue
		}

		addrs, err := iface.Addrs()
		if err != nil {
			log.Printf("%s: could not get adresses: %v", iface.Name, err)
			continue
		}

		for _, addr := range addrs {
			if len(addrs) == 0 {
				continue
			}
			ipv4, mask := toIPv4(addr.String())
			if ipv4 == "" || mask == "" {
				continue
			}
			fmt.Printf("\n%s [%s]\n", iface.Name, iface.Flags)
			fmt.Printf("IPv4: %s\nMask: %s\n", ipv4, mask)
		}
	}
}
