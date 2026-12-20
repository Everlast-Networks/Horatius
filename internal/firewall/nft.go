package firewall

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"sort"
	"strings"
	"syscall"
	"time"
)

const Table = "en_horatius"
const owner = "Everlast Networks Horatius managed v1"

type Ban struct {
	IP     netip.Addr
	Scope  string
	Expiry time.Time
}
type Policy struct {
	Extended                          []netip.Prefix `json:"-"`
	OutboundTCP, OutboundUDP          []uint16
	FeedUID                           uint32
	AI, Protected                     []netip.Prefix
	Bans                              []Ban
	SSHPorts, HTTPPorts, HTTPUDPPorts []uint16
}

func family(prefixes []netip.Prefix, v4 bool) string {
	unique := map[string]bool{}
	for _, prefix := range prefixes {
		if prefix.Addr().Is4() == v4 {
			unique[prefix.Masked().String()] = true
		}
	}
	var networks []string
	for network := range unique {
		networks = append(networks, network)
	}
	sort.Strings(networks)
	return strings.Join(networks, ", ")
}

func ports(selected, defaults []uint16) string {
	if len(selected) == 0 {
		selected = defaults
	}
	var formatted []string
	for _, port := range selected {
		formatted = append(formatted, fmt.Sprint(port))
	}
	if len(formatted) == 1 {
		return formatted[0]
	}
	return "{ " + strings.Join(formatted, ", ") + " }"
}

func Render(policy Policy, exists bool, now time.Time) string {
	var builder strings.Builder
	if exists {
		fmt.Fprintln(&builder, "delete table inet "+Table)
	}
	fmt.Fprintf(&builder, "add table inet %s { comment %q; }\n", Table, owner)
	for _, v4 := range []bool{true, false} {
		suffix, typ, proto := "6", "ipv6_addr", "ip6"
		if v4 {
			suffix, typ, proto = "4", "ipv4_addr", "ip"
		}
		for _, setSpec := range []struct {
			name     string
			prefixes []netip.Prefix
		}{{"ai", policy.AI}, {"protected", policy.Protected}, {"extended", policy.Extended}} {
			setName := setSpec.name + suffix
			fmt.Fprintf(&builder, "add set inet %s %s { type %s; flags interval; auto-merge; }\n", Table, setName, typ)
			if elements := family(setSpec.prefixes, v4); elements != "" {
				fmt.Fprintf(&builder, "add element inet %s %s { %s }\n", Table, setName, elements)
			}
		}
		for _, scope := range []string{"ssh", "http", "network"} {
			setName := scope + suffix
			fmt.Fprintf(&builder, "add set inet %s %s { type %s; flags timeout; }\n", Table, setName, typ)
			items := map[string]int64{}
			for _, ban := range policy.Bans {
				if ban.IP.Is4() != v4 || ban.Scope != scope {
					continue
				}
				sec := int64(ban.Expiry.Sub(now) / time.Second)
				if sec > items[ban.IP.String()] {
					items[ban.IP.String()] = sec
				}
			}
			var entries []string
			for ip, sec := range items {
				entries = append(entries, fmt.Sprintf("%s timeout %ds", ip, sec))
			}
			sort.Strings(entries)
			if len(entries) > 0 {
				fmt.Fprintf(&builder, "add element inet %s %s { %s }\n", Table, setName, strings.Join(entries, ", "))
			}
		}
		_ = proto
	}
	fmt.Fprintf(&builder, "add chain inet %s input { type filter hook input priority 10; policy accept; }\n", Table)
	fmt.Fprintf(&builder, "add rule inet %s input iifname \"lo\" return\nadd rule inet %s input ct direction reply return\nadd rule inet %s input ct state related return\n", Table, Table, Table)
	for _, v4 := range []bool{true, false} {
		suffix, proto := "6", "ip6"
		if v4 {
			suffix, proto = "4", "ip"
		}
		fmt.Fprintf(&builder, "add rule inet %s input %s saddr @protected%s return\n", Table, proto, suffix)
		fmt.Fprintf(&builder, "add rule inet %s input %s saddr @extended%s counter drop\n", Table, proto, suffix)
		fmt.Fprintf(&builder, "add rule inet %s input %s saddr @network%s counter drop\n", Table, proto, suffix)
		fmt.Fprintf(&builder, "add rule inet %s input %s saddr @ai%s counter drop\n", Table, proto, suffix)
		fmt.Fprintf(&builder, "add rule inet %s input %s saddr @ssh%s tcp dport %s counter drop\n", Table, proto, suffix, ports(policy.SSHPorts, []uint16{22}))
		fmt.Fprintf(&builder, "add rule inet %s input %s saddr @http%s tcp dport %s counter drop\n", Table, proto, suffix, ports(policy.HTTPPorts, []uint16{80, 443}))
		fmt.Fprintf(&builder, "add rule inet %s input %s saddr @http%s udp dport %s counter drop\n", Table, proto, suffix, ports(policy.HTTPUDPPorts, []uint16{443}))
	}
	writeOutgoingRules(&builder, policy)
	return builder.String()
}

type Backend struct{ Path string }

func (backend Backend) run(ctx context.Context, stdin string, args ...string) ([]byte, error) {
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, backend.Path, args...)
	cmd.Stdin = strings.NewReader(stdin)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return out, fmt.Errorf("nft %v: %w: %s", args, err, stderr.String())
	}
	return out, nil
}

func (backend Backend) Owned(ctx context.Context) (bool, error) {
	out, err := backend.run(ctx, "", "-j", "list", "tables")
	if err != nil {
		return false, err
	}
	var ruleset struct {
		NFT []struct {
			Table *struct{ Family, Name string }
		} `json:"nftables"`
	}
	if err = json.Unmarshal(out, &ruleset); err != nil {
		return false, err
	}
	for _, entry := range ruleset.NFT {
		if entry.Table != nil && entry.Table.Family == "inet" && entry.Table.Name == Table {
			_, err = backend.snapshot(ctx)
			return err == nil, err
		}
	}
	return false, nil
}

func (backend Backend) snapshot(ctx context.Context) ([]map[string]any, error) {
	out, err := backend.run(ctx, "", "-j", "list", "table", "inet", Table)
	if err != nil {
		return nil, err
	}
	var ruleset struct {
		NFT []map[string]any `json:"nftables"`
	}
	if err = json.Unmarshal(out, &ruleset); err != nil {
		return nil, err
	}
	tableCount := 0
	for _, object := range ruleset.NFT {
		if table, ok := object["table"].(map[string]any); ok {
			if table["name"] != Table || table["family"] != "inet" || table["comment"] != owner {
				return nil, fmt.Errorf("table ownership mismatch")
			}
			tableCount++
		}
	}
	if tableCount != 1 {
		return nil, fmt.Errorf("missing or ambiguous ownership")
	}
	return ruleset.NFT, nil
}

func (backend Backend) CheckExisting(ctx context.Context, approved bool) error {
	out, err := backend.run(ctx, "", "-j", "list", "tables")
	if err != nil {
		return err
	}
	var ruleset struct {
		NFT []struct {
			Table *struct{ Family, Name string }
		} `json:"nftables"`
	}
	if err = json.Unmarshal(out, &ruleset); err != nil {
		return err
	}
	for _, entry := range ruleset.NFT {
		if entry.Table != nil && (entry.Table.Family != "inet" || entry.Table.Name != Table) && !approved {
			return fmt.Errorf("existing firewall policy requires reviewed acknowledgement")
		}
	}
	return nil
}

func (backend Backend) Digest(ctx context.Context) ([32]byte, error) {
	var zero [32]byte
	objects, err := backend.snapshot(ctx)
	if err != nil {
		return zero, err
	}
	sets := map[string]bool{}
	chains := map[string]bool{}
	rules := map[string]int{}
	var clean func(any) any
	clean = func(value any) any {
		switch fieldValue := value.(type) {
		case map[string]any:
			for key, field := range fieldValue {
				switch key {
				case "handle", "packets", "bytes", "expires":
					delete(fieldValue, key)
				default:
					fieldValue[key] = clean(field)
				}
			}
		case []any:
			for index, element := range fieldValue {
				fieldValue[index] = clean(element)
			}
		}
		return value
	}
	var stable []any
	for _, object := range objects {
		if _, ok := object["metainfo"]; ok {
			continue
		}
		if set, ok := object["set"].(map[string]any); ok {
			sets[fmt.Sprint(set["name"])] = true
		}
		if chain, ok := object["chain"].(map[string]any); ok {
			name, _ := chain["name"].(string)
			if (name != "input" && name != "output") || chains[name] || chain["hook"] != name || chain["policy"] != "accept" || chain["type"] != "filter" || chain["prio"] != float64(10) {
				return zero, fmt.Errorf("unexpected chain")
			}
			chains[name] = true
		}
		if rule, ok := object["rule"].(map[string]any); ok {
			chain, _ := rule["chain"].(string)
			if chain != "input" && chain != "output" {
				return zero, fmt.Errorf("Unexpected chain in the firewall rule.")
			}
			rules[chain]++
		}
		stable = append(stable, clean(object))
	}
	for _, name := range []string{"ai4", "ai6", "protected4", "protected6", "ssh4", "ssh6", "http4", "http6", "extended4", "extended6", "network4", "network6"} {
		if !sets[name] {
			return zero, fmt.Errorf("missing set %s", name)
		}
	}
	outputCount := rules["output"]
	if len(sets) != 12 || !chains["input"] || rules["input"] != 17 || (!chains["output"] && outputCount != 0) || (chains["output"] && (outputCount < 7 || outputCount > 10)) {
		return zero, fmt.Errorf("unexpected managed table structure: %d sets %d chains %d rules", len(sets), len(chains), rules["input"]+outputCount)
	}
	encoded, err := json.Marshal(stable)
	return sha256.Sum256(encoded), err
}

func (backend Backend) Check(ctx context.Context, policy Policy, approved bool) error {
	if err := backend.CheckExisting(ctx, approved); err != nil {
		return err
	}
	exists, err := backend.Owned(ctx)
	if err != nil {
		return err
	}
	_, err = backend.run(ctx, Render(policy, exists, time.Now()), "--check", "-f", "-")
	return err
}

func (backend Backend) Apply(ctx context.Context, policy Policy, enforce bool) error {
	exists, applyErr := backend.Owned(ctx)
	if applyErr != nil {
		return applyErr
	}
	if !enforce {
		if !exists {
			return nil
		}
		_, applyErr = backend.run(ctx, "delete table inet "+Table+"\n", "-f", "-")
		return applyErr
	}
	var previous []byte
	if exists {
		previous, applyErr = backend.run(ctx, "", "-s", "list", "table", "inet", Table)
		if applyErr != nil {
			return applyErr
		}
	}
	script := Render(policy, exists, time.Now())
	if _, applyErr = backend.run(ctx, script, "--check", "-f", "-"); applyErr != nil {
		return applyErr
	}
	if _, applyErr = backend.run(ctx, script, "-f", "-"); applyErr != nil {
		return applyErr
	}
	if _, applyErr = backend.Digest(ctx); applyErr == nil {
		applyErr = backend.VerifyCoverage(ctx, policy)
	}
	if applyErr == nil {
		return nil
	}
	recovery, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	owned, err := backend.Owned(recovery)
	if err != nil {
		return errors.Join(applyErr, err)
	}
	rollback := ""
	if owned {
		rollback = "delete table inet " + Table + "\n"
	}
	if len(previous) > 0 {
		rollback += string(previous) + "\n"
	}
	if rollback != "" {
		if _, err = backend.run(recovery, rollback, "--check", "-f", "-"); err == nil {
			_, err = backend.run(recovery, rollback, "-f", "-")
		}
	}
	return errors.Join(applyErr, err)
}

func NativePath() (string, error) {
	for _, path := range []string{"/usr/sbin/nft", "/sbin/nft"} {
		if st, err := os.Stat(path); err == nil && st.Mode().IsRegular() && st.Mode().Perm()&0022 == 0 && st.Sys().(*syscall.Stat_t).Uid == 0 {
			return path, nil
		}
	}
	return "", fmt.Errorf("trusted nft executable unavailable")
}
