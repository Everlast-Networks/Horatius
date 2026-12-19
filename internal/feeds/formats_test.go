package feeds

import (
	"net/netip"
	"testing"
)

const claudeFixture = "## Outbound IP addresses\n### IPv4\n```text wrap\n160.79.104.0/21\n153.61.208.0/20\n```\n## Inbound IP addresses\n### IPv4\n```text wrap\n160.79.104.0/23\n153.61.224.0/22\n```\n### IPv6\n```text wrap\n2607:6bc0::/48\n```\n## Phased-out IP addresses\n```text wrap\n34.162.46.92/32\n```\n"

func TestClaudeDirectionalFeeds(test *testing.T) {
	for _, tc := range []struct {
		format   string
		count    int
		required string
	}{{"claude-outbound-md", 2, "153.61.208.0/20"}, {"claude-inbound-md", 3, "2607:6bc0::/48"}} {
		out, err := parseFeed(Feed{Format: tc.format}, []byte(claudeFixture))
		if err != nil || len(out) != tc.count {
			test.Fatalf("%s: %v %v", tc.format, out, err)
		}
		found := false
		for _, prefix := range out {
			if prefix == netip.MustParsePrefix(tc.required) {
				found = true
			}
			if prefix.String() == "34.162.46.92/32" {
				test.Fatal("retired prefix included")
			}
		}
		if !found {
			test.Fatal("missing direction-specific address")
		}
	}
}

func TestClaudeRejectUnsafeOrAmbiguous(test *testing.T) {
	for _, body := range []string{"## Outbound IP addresses\n### IPv4\n```text\n10.0.0.0/24\n```", claudeFixture + claudeFixture, "## Outbound IP addresses\n### IPv4\n```text\n8.8.8.8/32\n"} {
		if _, err := parseClaudeMarkdown([]byte(body), "Outbound IP addresses"); err == nil {
			test.Fatal("invalid document accepted")
		}
	}
}

func TestAmazonFormats(test *testing.T) {
	for _, body := range []string{`{"prefixes":[{"ipv4Prefix":"8.8.8.8"}]}`, `<html><pre><code>{&quot;prefixes&quot;:[{&quot;ip_prefix&quot;:&quot;8.8.8.8/32&quot;}]}</code></pre></html>`} {
		prefixes, err := parseAmazon([]byte(body))
		if err != nil || len(prefixes) != 1 || prefixes[0].String() != "8.8.8.8/32" {
			test.Fatal(prefixes, err)
		}
	}
	for _, body := range []string{`{"prefixes":[{"ipv4Prefix":"::1"}]}`, `{"prefixes":[{"ip_prefix":"0.0.0.0/0"}]}`, `<p>8.8.8.8</p>`, `{"prefixes":[{"unknown":"8.8.8.8"}]}`} {
		if _, err := parseAmazon([]byte(body)); err == nil {
			test.Fatal("unsafe or unsupported source accepted")
		}
	}
}

func TestExpandedRegistryPolicy(test *testing.T) {
	seen := map[string]bool{}
	for _, feed := range Registry {
		if seen[feed.ID] {
			test.Fatal("duplicate", feed.ID)
		}
		seen[feed.ID] = true
		if feed.ID == "anthropic.connectors" && !feed.Enforce {
			test.Fatal("connector feed not eligible")
		}
		if (feed.ID == "anthropic.api" || feed.Format == "amazon-page") && feed.Enforce {
			test.Fatal("mixed or destination feed marked enforceable", feed.ID)
		}
	}
	if !seen["anthropic.connectors"] || !seen["anthropic.agent"] || !seen["amazon.user"] {
		test.Fatal("missing feeds")
	}
}
