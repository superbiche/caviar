// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Michel Tomas

package redact

import (
	"strings"
	"testing"
)

// signedLinks are links as the S3 and Google tools print them. EXPIRES is the
// parameter that says how long the link lives.
func signedLinks() []string {
	id, sig := "AS"+"IA"+synth(3, 16, "ABCDEFGHJKMNPQRSTVWXYZ234567"), synth(5, 64, "0123456789abcdef")
	token := "IQoJb3JpZ2luX2Vj" + synth(7, 300, "ABCDEFGHabcdefgh0123456789") + "%2F" + synth(9, 40, "abcdefgh0123") + "%3D%3D"
	s3 := "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=" + id + "%2F20261223%2Feu-west-3%2Fs3%2Faws4_request&X-Amz-Date=20261223T101500Z&EXPIRES&X-Amz-Security-Token=" + token + "&X-Amz-SignedHeaders=host&X-Amz-Signature=" + sig
	google := "X-Goog-Algorithm=GOOG4-RSA-SHA256&X-Goog-Credential=app%40example.iam.gserviceaccount.com%2F20261223%2Fauto%2Fstorage%2Fgoog4_request&X-Goog-Date=20261223T101500Z&EXPIRES&X-Goog-SignedHeaders=host&X-Goog-Signature=" + sig + sig
	last := "X-Amz-Credential=" + id + "/20261223/auto/s3/aws4_request&X-Amz-Signature=" + sig + "&EXPIRES"
	return []string{"https://files.example.com/a%20b.zip?" + s3, "https://storage.example.com/b/o.png?" + google, "http://localhost:9000/b/o?x-id=GetObject&" + last}
}

func linkFor(link, value string) string {
	name := "X-Amz-Expires="
	if strings.Contains(link, "X-Goog-") {
		name = "X-Goog-Expires="
	}
	return strings.Replace(link, "EXPIRES", name+value, 1)
}

// linkPlaces are texts where a tool prints a link: @ is the link.
var linkPlaces = []string{
	"@", "download: @\n", `{"url":"@"}`, `curl -o a.zip '@'`, "[file](@)", "See @.", "| a | @ |", "<@>", "**@**", "Location: @\r\n", "a @ b @ c", "`@`", "Open `@` now.",
}

func linkForms(link string) []string {
	return []string{link, strings.ReplaceAll(link, "&", "&amp;"), strings.ReplaceAll(link, "&", `\u0026`), strings.ReplaceAll(link, "/", `\/`), strings.ReplaceAll(link, "&", "&#38;")}
}

func TestShortLinks(t *testing.T) {
	for _, profile := range []string{"full-1", "fast-1"} {
		r, err := NewProfile([]byte(strings.Repeat("k", 32)), profile)
		if err != nil {
			t.Fatal(err)
		}
		for _, link := range signedLinks() {
			for _, value := range []string{"1", "60", "900", "3599", "3600"} {
				for _, form := range linkForms(linkFor(link, value)) {
					for _, place := range linkPlaces {
						in := strings.ReplaceAll(place, "@", form)
						if out, hits, err := r.String(in); err != nil || out != in {
							t.Errorf("%s: a link of %s seconds is cut: %v %v\n %q\n %q", profile, value, hits, err, in, out)
						}
					}
				}
			}
			in := map[string]any{"url": linkFor(link, "900"), "links": []any{linkFor(link, "60")}}
			if _, hits, err := r.Value(in); err != nil || len(hits) != 0 {
				t.Errorf("%s: a link in a value is cut: %v %v", profile, hits, err)
			}
		}
	}
}

// otherLinks are signed links that the guard leaves to the rows.
func otherLinks() []string {
	links := signedLinks()
	var out []string
	for _, link := range links {
		for _, value := range []string{"", "0", "3601", "7200", "86400", "604800", "99999", "0900", "+900", "-1", "9e2", "900s", "900%20", "900.5", "abc", "3600000", "$EXPIRES"} {
			out = append(out, linkFor(link, value))
		}
		short := linkFor(link, "900")
		out = append(out,
			strings.Replace(link, "&EXPIRES", "", 1),                                    // no life stated
			short+"&X-Amz-Expires=900",                                                  // stated twice
			short+"&x-amz-expires=604800",                                               // in another case
			short+"&next=https%3A%2F%2Fx.io%2F%3FX-Goog-Expires%3D604800",               // in a link inside
			strings.Replace(link, "EXPIRES", "x-amz-expires=900", 1),                    // not the name of the parameter
			strings.Replace(link, "EXPIRES", "MaX-Amz-Expires=900", 1),                  // the end of another name
			strings.Replace(link, "EXPIRES", "Expires=900", 1),                          // a date
			"X-Amz-Expires=900 "+strings.Replace(link, "&EXPIRES", "", 1),               // outside the link
			"https://x.io/?X-Amz-Expires=900,"+strings.Replace(link, "&EXPIRES", "", 1), // of another link
		)
	}
	return append(out, strings.Replace(links[0], "EXPIRES", "X-Goog-Expires=900", 1), strings.Replace(links[1], "EXPIRES", "X-Amz-Expires=900", 1))
}

// TestOtherLinks: every other signed link is redacted as if the guard did not
// exist.
func TestOtherLinks(t *testing.T) {
	r := keyed()
	for _, in := range otherLinks() {
		out, signed := v8String(t, r, in), 0
		for _, param := range strings.Split(in[strings.LastIndexByte(in, '?')+1:], "&") {
			name, value, _ := strings.Cut(param, "=")
			if name == "X-Amz-Signature" || name == "X-Goog-Signature" || name == "X-Amz-Security-Token" {
				if signed++; strings.Contains(out, value) {
					t.Errorf("readable: %q", out)
				}
			}
		}
		if signed == 0 {
			t.Errorf("no signature in %q", in)
		}
	}
}

// TestShortLinkKeepsTheRest: the guard is for the values that sign the link,
// not for another credential beside them.
func TestShortLinkKeepsTheRest(t *testing.T) {
	link := linkFor(signedLinks()[0], "900")
	id := link[strings.Index(link, "Credential=")+11:][:20]
	secret := "k7" + synth(11, 14, cAlnum) + "Q2"
	github := "gh" + "p_" + synth(13, 36, cAlnum)
	for _, c := range [][2]string{
		{link + " " + id, " " + id},
		{link + "&key=" + secret, secret},
		{link + "&X-Goog-Signature=" + secret, secret},
		{link + "#token=" + github, github},
		{link + "?token=" + github, github},
		{link + "&t=" + github, github},
		{strings.Replace(link, "https://", "https://app:"+secret+"@", 1), secret},
		{strings.Replace(link, "X-Amz-Algorithm", "X-Amz-Credential", 1) + `","password":"` + secret + `"`, secret},
		{"DOWNLOAD_TOKEN=" + link, id},
		{`{"X-Amz-Expires": "900", "X-Amz-Security-Token": "` + secret + `"}`, secret},
	} {
		if out := v8String(t, keyed(), c[0]); strings.Contains(out, c[1]) {
			t.Errorf("%q stays readable in %q", c[1], out)
		} else if again := v8String(t, keyed(), out); again != out {
			t.Errorf("not idempotent: %q", c[0])
		}
	}
}
