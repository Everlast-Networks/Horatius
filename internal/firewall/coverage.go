package firewall

import (
	"context"
	"fmt"
	"net/netip"
	"sort"
)

type interval struct{ first, last netip.Addr }

func prefixInterval(prefix netip.Prefix) interval {
	prefix = prefix.Masked()
	address := prefix.Addr()
	octets := address.AsSlice()
	for index := prefix.Bits(); index < address.BitLen(); index++ {
		octets[index/8] |= 1 << uint(7-index%8)
	}
	end, _ := netip.AddrFromSlice(octets)
	return interval{address, end}
}

func nativeInterval(element any) (interval, error) {
	switch entry := element.(type) {
	case string:
		if prefix, err := netip.ParsePrefix(entry); err == nil && !prefix.Addr().Is4In6() {
			return prefixInterval(prefix), nil
		}
		if address, err := netip.ParseAddr(entry); err == nil && !address.Is4In6() && address.Zone() == "" {
			return interval{address, address}, nil
		}
	case map[string]any:
		if prefixSpec, ok := entry["prefix"].(map[string]any); ok {
			addressText, ok1 := prefixSpec["addr"].(string)
			length, ok2 := prefixSpec["len"].(float64)
			if ok1 && ok2 && length >= 0 && length <= 128 && length == float64(int(length)) {
				if ip, err := netip.ParsePrefix(fmt.Sprintf("%s/%d", addressText, int(length))); err == nil && !ip.Addr().Is4In6() {
					return prefixInterval(ip), nil
				}
			}
		}
		if bounds, ok := entry["range"].([]any); ok && len(bounds) == 2 {
			startInterval, err := nativeInterval(bounds[0])
			endInterval, endErr := nativeInterval(bounds[1])
			if err == nil && endErr == nil && startInterval.first == startInterval.last && endInterval.first == endInterval.last && startInterval.first.BitLen() == endInterval.last.BitLen() && startInterval.first.Compare(endInterval.last) <= 0 {
				return interval{startInterval.first, endInterval.last}, nil
			}
		}
		if elem, ok := entry["elem"].(map[string]any); ok {
			return nativeInterval(elem["val"])
		}
	}
	return interval{}, fmt.Errorf("The native address set has an unsupported element.")
}

func mergeIntervals(intervals []interval) []interval {
	sort.Slice(intervals, func(index, offset int) bool { return intervals[index].first.Compare(intervals[offset].first) < 0 })
	var out []interval
	for _, interval := range intervals {
		if len(out) > 0 {
			previous := &out[len(out)-1]
			next := previous.last.Next()
			if previous.first.BitLen() == interval.first.BitLen() && (interval.first.Compare(previous.last) <= 0 || next.IsValid() && interval.first.Compare(next) <= 0) {
				if interval.last.Compare(previous.last) > 0 {
					previous.last = interval.last
				}
				continue
			}
		}
		out = append(out, interval)
	}
	return out
}

func verifyCoverage(objects []map[string]any, policy Policy) error {
	return verifySets(objects, map[string][]netip.Prefix{"ai": policy.AI, "protected": policy.Protected, "extended": policy.Extended})
}

// VerifyExtended includes the exceptions which take precedence over inbound rules.
func (backend Backend) VerifyExtended(ctx context.Context, prefixes, protected []netip.Prefix) error {
	objects, err := backend.snapshot(ctx)
	if err != nil {
		return err
	}
	return verifySets(objects, map[string][]netip.Prefix{"extended": prefixes, "protected": protected})
}

func verifySets(objects []map[string]any, policies map[string][]netip.Prefix) error {
	expected := map[string][]interval{}
	for name, ps := range policies {
		expected[name+"4"] = nil
		expected[name+"6"] = nil
		for _, prefix := range ps {
			if !prefix.IsValid() || prefix.Addr().Is4In6() {
				return fmt.Errorf("Invalid policy prefix.")
			}
			suffix := "6"
			if prefix.Addr().Is4() {
				suffix = "4"
			}
			expected[name+suffix] = append(expected[name+suffix], prefixInterval(prefix))
		}
	}
	seen := map[string]bool{}
	for _, obj := range objects {
		set, ok := obj["set"].(map[string]any)
		if !ok {
			continue
		}
		name, _ := set["name"].(string)
		want, ok := expected[name]
		if !ok {
			continue
		}
		if seen[name] {
			return fmt.Errorf("Duplicate native set %s.", name)
		}
		seen[name] = true
		typ := "ipv6_addr"
		if name[len(name)-1] == '4' {
			typ = "ipv4_addr"
		}
		if set["type"] != typ {
			return fmt.Errorf("Incorrect address type in %s.", name)
		}
		got, err := setIntervals(set)
		if err != nil {
			return fmt.Errorf("Set %s: %w", name, err)
		}
		observedIntervals, expectedIntervals := mergeIntervals(got), mergeIntervals(want)
		if len(observedIntervals) != len(expectedIntervals) {
			return fmt.Errorf("Native set %s does not match the requested addresses.", name)
		}
		for index := range observedIntervals {
			if observedIntervals[index] != expectedIntervals[index] {
				return fmt.Errorf("Native set %s does not match the requested addresses.", name)
			}
		}
	}
	for name := range expected {
		if !seen[name] {
			return fmt.Errorf("Native set %s is missing.", name)
		}
	}
	return nil
}

func (backend Backend) VerifyCoverage(ctx context.Context, policy Policy) error {
	objects, err := backend.snapshot(ctx)
	if err != nil {
		return err
	}
	if err := verifyOutbound(objects, policy); err != nil {
		return err
	}
	return verifyCoverage(objects, policy)
}

func setIntervals(set map[string]any) ([]interval, error) {
	var got []interval
	raw, ok := set["elem"]
	if !ok {
		return got, nil
	}
	elements, ok := raw.([]any)
	if !ok {
		elements = []any{raw}
	}
	for _, element := range elements {
		interval, err := nativeInterval(element)
		if err != nil {
			return nil, err
		}
		got = append(got, interval)
	}
	return mergeIntervals(got), nil
}

func (backend Backend) CheckMembership(ctx context.Context, ps []netip.Prefix) error {
	if len(ps) == 0 || len(ps) > 12000 {
		return fmt.Errorf("Supply between 1 and 12000 IP prefixes.")
	}
	if _, err := backend.Digest(ctx); err != nil {
		return err
	}
	objects, err := backend.snapshot(ctx)
	if err != nil {
		return err
	}
	return membership(objects, ps)
}

func membership(objects []map[string]any, ps []netip.Prefix) error {
	sets := map[string][]interval{}
	for _, object := range objects {
		set, ok := object["set"].(map[string]any)
		if !ok {
			continue
		}
		name, _ := set["name"].(string)
		switch name {
		case "ai4", "ai6", "protected4", "protected6", "extended4", "extended6":
			intervals, err := setIntervals(set)
			if err != nil {
				return err
			}
			sets[name] = intervals
		}
	}
	for _, name := range []string{"ai4", "ai6", "protected4", "protected6"} {
		if _, ok := sets[name]; !ok {
			return fmt.Errorf("The native set %s is missing.", name)
		}
	}
	for _, suffix := range []string{"4", "6"} {
		sets["ai"+suffix] = mergeIntervals(append(sets["ai"+suffix], sets["extended"+suffix]...))
	}
	for _, prefix := range ps {
		if !prefix.IsValid() || prefix.Addr().Is4In6() {
			return fmt.Errorf("Invalid IP prefix.")
		}
		want := prefixInterval(prefix)
		suffix := "6"
		if prefix.Addr().Is4() {
			suffix = "4"
		}
		found := false
		for _, interval := range sets["ai"+suffix] {
			if interval.first.Compare(want.first) <= 0 && interval.last.Compare(want.last) >= 0 {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("The permanent inbound policy does not contain all of %s.", prefix)
		}
		for _, interval := range sets["protected"+suffix] {
			if interval.first.Compare(want.last) <= 0 && interval.last.Compare(want.first) >= 0 {
				return fmt.Errorf("The management exceptions overlap %s. Horatius may permit this traffic.", prefix)
			}
		}
	}
	return nil
}
