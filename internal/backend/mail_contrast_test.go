package backend

import (
	"math"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// The digest's finding links and zero counts must stay readable in every
// theme a client may apply (WCAG AA, 4.5:1 for their 13 px text):
//   - light: the inline color on the white card;
//   - clients that honor the dark rules (prefers-color-scheme, [data-ogsc]):
//     the class color on the dark card #171717;
//   - Outlook 2019 for Mac, which honors neither and inverts only near-black
//     text: the inline color must be the body text color, which it turns light.
const (
	mailWhiteCard = "#ffffff"
	mailDarkCard  = "#171717"
	mailBodyText  = "#171717"
	wcagAA        = 4.5
)

func relLuminance(t *testing.T, hex string) float64 {
	t.Helper()
	hex = strings.TrimPrefix(hex, "#")
	if len(hex) != 6 {
		t.Fatalf("bad color %q", hex)
	}
	var c [3]float64
	for i := 0; i < 3; i++ {
		v, err := strconv.ParseUint(hex[2*i:2*i+2], 16, 8)
		if err != nil {
			t.Fatalf("bad color %q: %v", hex, err)
		}
		s := float64(v) / 255
		if s <= 0.04045 {
			c[i] = s / 12.92
		} else {
			c[i] = math.Pow((s+0.055)/1.055, 2.4)
		}
	}
	return 0.2126*c[0] + 0.7152*c[1] + 0.0722*c[2]
}

func contrast(t *testing.T, a, b string) float64 {
	la, lb := relLuminance(t, a), relLuminance(t, b)
	if la < lb {
		la, lb = lb, la
	}
	return (la + 0.05) / (lb + 0.05)
}

// darkRuleColor returns the color the head's dark rules give a class, and
// checks that the media query and the [data-ogsc] rule agree.
func darkRuleColor(t *testing.T, html, class string) string {
	t.Helper()
	media := regexp.MustCompile(`\.`+class+` \{ color: (#[0-9a-f]{6}) !important; \}`).FindAllStringSubmatch(html, -1)
	ogsc := regexp.MustCompile(`\[data-ogsc\] \.` + class + ` \{ color: (#[0-9a-f]{6}) !important; \}`).FindStringSubmatch(html)
	if len(media) == 0 || ogsc == nil {
		t.Fatalf("no dark rules for .%s", class)
	}
	for _, m := range media {
		if m[1] != ogsc[1] {
			t.Fatalf(".%s dark colors differ: %s vs %s", class, m[1], ogsc[1])
		}
	}
	return ogsc[1]
}

func checkReadable(t *testing.T, what, inline, dark string) {
	t.Helper()
	if inline != mailBodyText {
		t.Errorf("%s inline color %s: Outlook 2019 for Mac keeps it on its dark card; use the body color %s", what, inline, mailBodyText)
	}
	if c := contrast(t, inline, mailWhiteCard); c < wcagAA {
		t.Errorf("%s light contrast %.2f:1 < %.1f:1", what, c, wcagAA)
	}
	if c := contrast(t, dark, mailDarkCard); c < wcagAA {
		t.Errorf("%s dark contrast %.2f:1 < %.1f:1", what, c, wcagAA)
	}
}

func TestDigestMailContrastAcrossThemes(t *testing.T) {
	msg, err := composeDigestMail("https://nsc.example", digestFixtureScan(), digestFixturePayload())
	if err != nil {
		t.Fatal(err)
	}
	html := msg.HTML

	linkDark := darkRuleColor(t, html, "gn-link")
	links := regexp.MustCompile(`<a class="gn-link" href="[^"]*" style="[^"]*color:(#[0-9a-f]{6});text-decoration:([a-z]+);`).FindAllStringSubmatch(html, -1)
	// The button's alt text (href before class) is not matched: it keeps the
	// indigo, as it shows only when images are blocked.
	var textLinks int
	for _, m := range links {
		textLinks++
		if m[2] != "underline" {
			t.Errorf("finding link without underline: it is told apart from body text only by it")
		}
		checkReadable(t, "finding link", m[1], linkDark)
	}
	if textLinks == 0 {
		t.Fatal("no finding links found in the digest")
	}

	zeroDark := darkRuleColor(t, html, "gn-zero")
	zeros := regexp.MustCompile(`class="gn-line gn-zero"[^>]*color:(#[0-9a-f]{6});font-weight:400;`).FindAllStringSubmatch(html, -1)
	if len(zeros) == 0 {
		t.Fatal("no zero-count cells found in the digest")
	}
	for _, m := range zeros {
		checkReadable(t, "zero count", m[1], zeroDark)
	}
}
