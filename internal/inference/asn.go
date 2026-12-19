package inference

import (
	"bufio"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"syscall"
)

type ASNDatabase struct{ prefixes map[netip.Prefix]uint32 }

func ReadASN(reader io.Reader) (*ASNDatabase, error) {
	asnDB := &ASNDatabase{map[netip.Prefix]uint32{}}
	bounded := &io.LimitedReader{R: reader, N: (80 << 20) + 1}
	scanner := bufio.NewScanner(bounded)
	scanner.Buffer(make([]byte, 4096), 4096)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 2 {
			return nil, fmt.Errorf("ASN database requires CIDR and numeric ASN")
		}
		prefix, prefixErr := netip.ParsePrefix(fields[0])
		number, err := strconv.ParseUint(fields[1], 10, 32)
		if prefixErr != nil || err != nil || number == 0 || prefix != prefix.Masked() || prefix.Bits() == 0 || prefix.Addr().Is4In6() {
			return nil, fmt.Errorf("Invalid ASN prefix record")
		}
		if old, ok := asnDB.prefixes[prefix]; ok && old != uint32(number) {
			return nil, fmt.Errorf("Conflicting ASN prefix record")
		}
		asnDB.prefixes[prefix] = uint32(number)
		if len(asnDB.prefixes) > 1500000 {
			return nil, fmt.Errorf("ASN database exceeds record limit")
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if bounded.N == 0 {
		return nil, fmt.Errorf("ASN input exceeds 80 MiB")
	}
	if len(asnDB.prefixes) == 0 {
		return nil, fmt.Errorf("ASN database is empty")
	}
	return asnDB, nil
}

func (asnDB *ASNDatabase) Lookup(ip netip.Addr) uint32 {
	ip = ip.Unmap()
	if !ip.IsValid() || !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return 0
	}
	for bits := ip.BitLen(); bits > 0; bits-- {
		if asn, ok := asnDB.prefixes[netip.PrefixFrom(ip, bits).Masked()]; ok {
			return asn
		}
	}
	return 0
}

func openLocalData(path string, max int64) (*os.File, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	st, err := file.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > max || st.Mode().Perm()&0022 != 0 {
		file.Close()
		return nil, fmt.Errorf("Expected a bounded regular local data file without group or public write access")
	}
	return file, nil
}

func (engine *Engine) LoadASN(path string) error {
	file, err := openLocalData(path, 80<<20)
	if err != nil {
		return err
	}
	defer file.Close()
	asnDB, err := ReadASN(file)
	if err == nil {
		engine.asn = asnDB
	}
	return err
}
