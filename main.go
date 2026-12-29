package main

import (
	"fmt"
	"log"
	"net"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
)

type Device struct {
	IP  net.IP
	MAC net.HardwareAddr
}

func parseAddr(addrs []net.Addr) (ip net.IP, ipNet *net.IPNet, ipv4 string, ipv6 []string, mask string) {

	for _, addr := range addrs {
		temp_ip, temp_ipNet, err := net.ParseCIDR(addr.String())
		if err != nil {
			continue
		}
		ip4 := temp_ip.To4()

		if ip4 != nil {
			ip = temp_ip
			ipNet = temp_ipNet
			ipv4 = ip4.String()
			mask = net.IP(ipNet.Mask).String()
		} else {
			ipv6 = append(ipv6, temp_ip.String())
		}
	}
	return ip, ipNet, ipv4, ipv6, mask
}

// iface - network interface, ip - local ipv4, network - obj with ip and mask
func ARPScan(iface *net.Interface, ip net.IP, network *net.IPNet) /*(error, dev []Device)*/ {
	//open networ interface
	handle, err := pcap.OpenLive(iface.Name, 65536, true, time.Second)

	if err != nil {
		panic(err)
	}

	defer handle.Close()

	err = handle.SetBPFFilter("arp")
	if err != nil {
		panic(err)
	}

	for currentIP := network.IP.Mask(network.Mask).To4(); network.Contains(currentIP); {
		targetIP := make(net.IP, len(currentIP))
		copy(targetIP, currentIP)
		if !targetIP.Equal(ip) {
			//arp request
			arp := &layers.ARP{
				//interface type = 1 for Ethernet
				AddrType: layers.LinkTypeEthernet,
				//protocol type | EthernetTypeIPv4 EthernetType = 0x0800
				Protocol: layers.EthernetTypeIPv4,
				//mac len 6 bytes
				HwAddressSize: 6,
				//ipv4 len 4 bytes
				ProtAddressSize: 4,
				//type of arp-message: 1-request 2-answer
				Operation: layers.ARPRequest,
				//local mask
				SourceHwAddress: []byte(iface.HardwareAddr),
				//local ip to IPv4 view
				SourceProtAddress: []byte(ip.To4()),
				//destination mac(undefind)
				DstHwAddress: []byte{0, 0, 0, 0, 0, 0},
				//target ip-adress
				DstProtAddress: []byte(targetIP),
			}

			//ethernet heading
			ethernet := &layers.Ethernet{
				//source mac
				SrcMAC: iface.HardwareAddr,
				//Broadcast MAC
				DstMAC: net.HardwareAddr{255, 255, 255, 255, 255, 255},
				//denote arp-packet inside ethernet-frame
				EthernetType: layers.EthernetTypeARP,
			}

			buffer := gopacket.NewSerializeBuffer()
			serr := gopacket.SerializeLayers(
				buffer,
				gopacket.SerializeOptions{},
				ethernet,
				arp,
			)

			if serr != nil {
				panic(serr)
			}

			if serr := handle.WritePacketData(buffer.Bytes()); serr != nil {
				panic(serr)
			}

			//append(dev, , )
		}
		fmt.Printf("Send request to %v\n", targetIP)
		incIP(currentIP)
	}

}

func incIP(ip net.IP) {
	for j := len(ip) - 1; j >= 0; j-- {
		ip[j]++
		if ip[j] != 0 {
			break
		}
	}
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

		//[fe80::1879:1233:1244:36d6/64 192.168.0.225/24]
		addrs, err := iface.Addrs()
		if err != nil {
			log.Printf("%s: could not get adresses: %v", iface.Name, err)
			continue
		}

		// for _, addr2 := range addrs {
		// 	ip, _, err := net.ParseCIDR(addr2.String())
		// 	if err != nil {
		// 		continue
		// 	}
		// 	incIP(ip.To4())
		// }

		ip, ipNet, ipv4, ipv6, mask := parseAddr(addrs)
		if ipv4 == "" {
			continue
		}
		fmt.Printf("\n%s [%s]\n", iface.Name, iface.Flags)
		fmt.Printf("IPv4: %s\nIPv6: %v\nMask: %s\n\n", ipv4, ipv6, mask)

		p_iface, err := net.InterfaceByName(iface.Name)
		if err != nil {
			panic(err)
		}
		ARPScan(p_iface, ip, ipNet)
	}
}
