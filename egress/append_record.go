// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Michel Tomas
package egress

import (
	"bytes"
	"context"
	"encoding/json"
	"regexp"
	"strings"
	"time"

	"github.com/superbiche/caviar/internal/spool"
	"github.com/superbiche/caviar/internal/wire"
)

var regexpUUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

// AppendIncidentRecord is the bundled keyless helper's closed-metadata boundary.
// It is not a content-redaction API and never accepts payloads, keys or excerpts.
// The caller must run it outside a hook's main thread under its own I/O timeout.
func AppendIncidentRecord(ctx context.Context, directory string, record []byte) error {
	if len(record) == 0 || len(record) > spool.RecordCap || record[len(record)-1] != '\n' || bytes.Count(record, []byte{'\n'}) != 1 {
		return failure("incident_delivery_failed")
	}
	decoded, err := wire.Decode(record)
	if err != nil {
		return failure("incident_delivery_failed")
	}
	object, ok := decoded.(map[string]any)
	if !ok || !exact(object, "specversion", "id", "source", "type", "time", "datacontenttype", "subject", "data") {
		return failure("incident_delivery_failed")
	}
	data, ok := object["data"].(map[string]any)
	if !ok || !exact(data, "schema", "kind", "class", "prio", "pass", "consumer", "instance", "store_source", "trust_domain", "key_epoch", "identity", "rule_profile", "rule", "fingerprint", "count", "code", "signal", "exposure", "context", "occurred_at", "observed_at", "findings_omitted") {
		return failure("incident_delivery_failed")
	}
	var event event
	decoder := json.NewDecoder(bytes.NewReader(record))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&event) != nil {
		return failure("incident_delivery_failed")
	}
	m := event.Data.Incident
	if event.SpecVersion != "1.0" || event.Type != "me.superbiche.caviar.incident.v1" || event.DataContentType != "application/json" || event.Data.Schema != "caviar-incident/1" || !validIncident(m, event.Subject) || m.Context == nil || m.OccurredAt != nil {
		return failure("incident_delivery_failed")
	}
	for _, name := range []string{m.Consumer, m.Instance, m.TrustDomain} {
		if !metadataPattern.MatchString(name) {
			return failure("incident_delivery_failed")
		}
	}
	if !regexpUUID.MatchString(event.ID) || event.Source != "urn:caviar:instance:"+m.Instance || event.Time != m.ObservedAt || !strings.HasSuffix(event.Time, "Z") {
		return failure("incident_delivery_failed")
	}
	if _, err = time.Parse(time.RFC3339Nano, event.Time); err != nil {
		return failure("incident_delivery_failed")
	}
	return spool.Append(ctx, directory, record)
}
