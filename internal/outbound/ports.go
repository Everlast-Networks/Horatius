package outbound

func Ports(policy string, tcp, udp []uint16) ([]uint16, []uint16) {
	switch policy {
	case "https":
		return []uint16{443}, []uint16{443}
	case "web":
		return []uint16{80, 443}, []uint16{443}
	case "custom":
		return tcp, udp
	}
	return nil, nil
}

func Label(policy string) string {
	switch policy {
	case "web":
		return "HTTP & HTTPS"
	case "https":
		return "HTTPS only"
	case "custom":
		return "Custom ports"
	case "off":
		return "Off"
	}
	return "Unknown"
}
