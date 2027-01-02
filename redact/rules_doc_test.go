// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Michel Tomas

package redact

import (
	"fmt"
	"maps"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

const rulesDocument = "../docs/RULES.md"

// rulesBlocks are the tables of docs/RULES.md, written from the code.
func rulesBlocks() map[string]string {
	code := func(lines []string) string { return "\n```text\n" + strings.Join(lines, "\n") + "\n```\n" }
	list := func(name string, words []string) string {
		return "- *" + name + "*: `" + strings.Join(words, "`, `") + "`.\n"
	}
	keys := func(set map[string]bool) []string { return slices.Sorted(maps.Keys(set)) }
	patterns := func(named [][2]any) string {
		var lines []string
		for _, n := range named {
			lines = append(lines, fmt.Sprintf("%-19s %s", n[0], n[1].(*regexp.Regexp)))
		}
		return code(lines)
	}

	table := func(shapes []shape) string {
		var rows []string
		for _, sh := range shapes {
			var options []string
			for _, o := range []struct {
				on   bool
				name string
			}{{sh.group > 0, "group"}, {sh.closed, "closed"}, {sh.before != nil, "edge"}, {sh.accept != nil, "check"}} {
				if o.on {
					options = append(options, o.name)
				}
			}
			if options == nil {
				options = []string{"-"}
			}
			rows = append(rows, fmt.Sprintf("%-20s %-16s %s", sh.id, strings.Join(options, ","), sh.body))
		}
		return code(rows)
	}
	var commands []string
	for _, c := range commandFlags {
		line := fmt.Sprintf("%-15s %-3s", c.command, c.flags)
		if c.user != 0 {
			line += " " + string(c.user)
		}
		if c.only != 0 {
			line = fmt.Sprintf("%-21s %s", line, map[byte]string{'s': "start", 'g': "glued"}[c.only])
		}
		commands = append(commands, strings.TrimRight(line, " "))
	}
	return map[string]string{
		"masks":       patterns([][2]any{{"mask", masks}}),
		"shapes":      table(shapes),
		"last-shapes": table(lastShapes),
		"commands":    code(commands),
		"names": "\n" + list("anchors", nameAnchors) + list("qualifiers", nameQualifiers) + list("not a token", notTokens) + list("not a password", notPasses) + list("strong", strongNames) +
			list("glued", gluedNames) + list("holder", passHolders) + list("not a secret key", notSecretKeys) + list("label", labels) + list("reader", readers),
		"patterns": patterns([][2]any{{"tag pair", tagPair}, {"pair value", pairValue}, {"typed value", typedValue}, {"fallback", fallback}, {"assignment", assignSep}, {"table", tableSep}, {"prose", proseSep},
			{"caller", blankCaller}, {"block scalar", blockScalar}, {"templated", templatedValue}, {"code", codeValue}, {"path", pathValue}, {"file", fileValue}, {"email", emailValue}, {"uuid", uuidValue},
			{"date", dateValue}, {"token", tokenValue}, {"validator", validatorValue}, {"numeric", assignNumeric}, {"dotted", assignDotted}, {"port mapping", portMapping}}),
		"guards": patterns([][2]any{{"template", references}, {"shell expansion", expansions}, {"elsewhere", elsewhere}, {"placeholder", placeholders}, {"regular expression", patternsValue}, {"opened", opened}, {"call", calls},
			{"cursor", cursorName}, {"csrf", csrfName}, {"request", requestName}, {"describing", describingName}, {"variable", variableName}, {"address", addressName}, {"kubernetes object", objectName}, {"systemd load", loadName},
			{"owner", ownerName}, {"plain word", plainWord}, {"plain setting", plainSetting}, {"plain label", plainLabel}, {"plain address", plainAddress}, {"loaded path", loadedPath}, {"imported name", importedName},
			{"sealed", sealedValue}, {"credential kind", credentialKinds}, {"credential variable", credentialVariable}, {"credential word", credentialWord}, {"vault field", vaultField}, {"plain names", plainNames},
			{"absolute path", absolutePath}, {"relative path", relativePath}, {"printing command", commandValue}, {"typed argument", typedValueIn}, {"joined code", joinedValue}, {"yaml tag", tagValue}, {"state", stateValue}, {"test value", testValue},
			{"link start", linkStart}, {"link", linkText}, {"link separator", linkSep}, {"lifetime name", lifetimes}, {"lifetime", hourValue}, {"link value", linkValue}, {"signature", signature}}) +
			"\n" + list("verdict", keys(verdictWord)) + list("subject", keys(subjectWord)),
		"structural": "`" + strings.Join(keys(structuralRules), "`, `") + "`",
	}
}

// TestTheRulesDocumentIsTheTable: docs/RULES.md states the tables of the code.
// CAVIAR_WRITE_RULES=1 writes them.
func TestTheRulesDocumentIsTheTable(t *testing.T) {
	raw, err := os.ReadFile(rulesDocument)
	if err != nil {
		t.Fatal(err)
	}
	doc := string(raw)
	for name, want := range rulesBlocks() {
		open := "<!-- rules:" + name + " -->"
		_, after, ok := strings.Cut(doc, open)
		got, _, closed := strings.Cut(after, "<!-- /rules -->")
		if !ok || !closed {
			t.Fatalf("no block %s", name)
		}
		if got == want {
			continue
		}
		if os.Getenv("CAVIAR_WRITE_RULES") == "" {
			t.Errorf("block %s differs from the code: run this test with CAVIAR_WRITE_RULES=1", name)
			continue
		}
		doc = strings.Replace(doc, open+got, open+want, 1)
	}
	if doc != string(raw) {
		if err := os.WriteFile(rulesDocument, []byte(doc), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if !strings.Contains(doc, "# Rules: "+RulesVersion+"\n") {
		t.Error("the document names another rules version")
	}
}
