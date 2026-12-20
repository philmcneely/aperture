package otlp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
)

type rawLogs struct {
	ResourceLogs *[]rawResourceLogs `json:"resourceLogs"`
}

type rawResourceLogs struct {
	Resource  *rawResource   `json:"resource"`
	ScopeLogs []rawScopeLogs `json:"scopeLogs"`
}

type rawResource struct {
	Attributes []rawKeyValue `json:"attributes"`
}

type rawScopeLogs struct {
	Scope      *rawScope      `json:"scope"`
	LogRecords []rawLogRecord `json:"logRecords"`
}

type rawScope struct {
	Attributes []rawKeyValue `json:"attributes"`
}

type rawLogRecord struct {
	TimeUnixNano         json.RawMessage `json:"timeUnixNano"`
	ObservedTimeUnixNano json.RawMessage `json:"observedTimeUnixNano"`
	SeverityText         string          `json:"severityText"`
	EventName            string          `json:"eventName"`
	Body                 *rawAnyValue    `json:"body"`
	Attributes           []rawKeyValue   `json:"attributes"`
	TraceID              string          `json:"traceId"`
	SpanID               string          `json:"spanId"`
}

type rawKeyValue struct {
	Key   string       `json:"key"`
	Value *rawAnyValue `json:"value"`
}

type rawAnyValue struct {
	StringValue *string         `json:"stringValue"`
	BoolValue   *bool           `json:"boolValue"`
	IntValue    json.RawMessage `json:"intValue"`
	DoubleValue *float64        `json:"doubleValue"`
	ArrayValue  *rawArrayValue  `json:"arrayValue"`
	KvlistValue *rawKvlistValue `json:"kvlistValue"`
	BytesValue  *string         `json:"bytesValue"`
}

type rawArrayValue struct {
	Values []rawAnyValue `json:"values"`
}

type rawKvlistValue struct {
	Values []rawKeyValue `json:"values"`
}

func validateJSONDepth(data []byte, maxDepth int) error {
	depth := 0
	inString := false
	escaped := false
	for _, b := range data {
		if inString {
			if escaped {
				escaped = false
				continue
			}
			if b == '\\' {
				escaped = true
			} else if b == '"' {
				inString = false
			}
			continue
		}
		switch b {
		case '"':
			inString = true
		case '{', '[':
			depth++
			if depth > maxDepth {
				return fmt.Errorf("json nesting exceeds %d", maxDepth)
			}
		case '}', ']':
			if depth > 0 {
				depth--
			}
		}
	}
	return nil
}

func parseJSONUint(raw json.RawMessage) (uint64, error) {
	s := strings.TrimSpace(string(raw))
	if s == "" || s == "null" {
		return 0, nil
	}
	if strings.HasPrefix(s, `"`) {
		var str string
		if err := json.Unmarshal(raw, &str); err != nil {
			return 0, err
		}
		s = strings.TrimSpace(str)
		if s == "" {
			return 0, nil
		}
	}
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid uint64 %q", s)
	}
	return n, nil
}

func parseJSONInt(raw json.RawMessage) (int64, error) {
	s := strings.TrimSpace(string(raw))
	if s == "" || s == "null" {
		return 0, fmt.Errorf("intValue missing")
	}
	if strings.HasPrefix(s, `"`) {
		var str string
		if err := json.Unmarshal(raw, &str); err != nil {
			return 0, err
		}
		s = strings.TrimSpace(str)
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid int64 %q", s)
	}
	return n, nil
}

func convertJSONAny(raw *rawAnyValue, depth int, limits Limits) (value, error) {
	if raw == nil {
		return value{}, fmt.Errorf("anyValue missing")
	}
	if depth > limits.MaxValueDepth {
		return value{}, fmt.Errorf("anyValue nesting exceeds %d", limits.MaxValueDepth)
	}
	set := 0
	var out value
	if raw.StringValue != nil {
		out = strValue(*raw.StringValue)
		set++
	}
	if raw.BoolValue != nil {
		out = boolValue(*raw.BoolValue)
		set++
	}
	if len(bytes.TrimSpace(raw.IntValue)) > 0 && string(bytes.TrimSpace(raw.IntValue)) != "null" {
		n, err := parseJSONInt(raw.IntValue)
		if err != nil {
			return value{}, err
		}
		out = intValue(n)
		set++
	}
	if raw.DoubleValue != nil {
		out = value{Kind: valueDouble, Double: *raw.DoubleValue}
		set++
	}
	if raw.BytesValue != nil {
		out = value{Kind: valueBytes, Str: *raw.BytesValue}
		set++
	}
	if raw.ArrayValue != nil {
		if len(raw.ArrayValue.Values) > limits.MaxArrayValues {
			return value{}, fmt.Errorf("arrayValue exceeds %d values", limits.MaxArrayValues)
		}
		arr := make([]value, 0, len(raw.ArrayValue.Values))
		for i := range raw.ArrayValue.Values {
			v, err := convertJSONAny(&raw.ArrayValue.Values[i], depth+1, limits)
			if err != nil {
				return value{}, err
			}
			arr = append(arr, v)
		}
		out = value{Kind: valueArray, Array: arr}
		set++
	}
	if raw.KvlistValue != nil {
		if len(raw.KvlistValue.Values) > limits.MaxArrayValues {
			return value{}, fmt.Errorf("kvlistValue exceeds %d values", limits.MaxArrayValues)
		}
		kv := make([]keyValue, 0, len(raw.KvlistValue.Values))
		for i := range raw.KvlistValue.Values {
			item, err := convertJSONKeyValue(&raw.KvlistValue.Values[i], depth+1, limits)
			if err != nil {
				return value{}, err
			}
			kv = append(kv, item)
		}
		out = value{Kind: valueKV, KV: kv}
		set++
	}
	if set == 0 {
		return value{}, fmt.Errorf("anyValue has no recognized value")
	}
	if set > 1 {
		return value{}, fmt.Errorf("anyValue sets multiple value variants")
	}
	return out, nil
}

func convertJSONKeyValue(raw *rawKeyValue, depth int, limits Limits) (keyValue, error) {
	if raw == nil || strings.TrimSpace(raw.Key) == "" {
		return keyValue{}, fmt.Errorf("attribute key required")
	}
	if len(raw.Key) > 200 {
		return keyValue{}, fmt.Errorf("attribute key exceeds 200 chars")
	}
	v, err := convertJSONAny(raw.Value, depth, limits)
	if err != nil {
		return keyValue{}, fmt.Errorf("attribute %q: %w", raw.Key, err)
	}
	return keyValue{Key: raw.Key, Value: v}, nil
}

func convertJSONAttrs(raw []rawKeyValue, limits Limits) ([]keyValue, error) {
	if len(raw) > limits.MaxAttributes {
		return nil, fmt.Errorf("attributes exceed %d", limits.MaxAttributes)
	}
	out := make([]keyValue, 0, len(raw))
	for i := range raw {
		kv, err := convertJSONKeyValue(&raw[i], 1, limits)
		if err != nil {
			return nil, err
		}
		out = append(out, kv)
	}
	return out, nil
}

func parseJSONLogs(data []byte, limits Limits) (*parsedLogs, error) {
	if err := validateJSONDepth(data, limits.MaxJSONDepth); err != nil {
		return nil, err
	}
	var raw rawLogs
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(&raw); err != nil {
		return nil, fmt.Errorf("invalid OTLP JSON: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("trailing JSON after OTLP payload")
	}
	if raw.ResourceLogs == nil {
		return nil, fmt.Errorf("resourceLogs required")
	}
	resources := *raw.ResourceLogs
	if len(resources) > limits.MaxResourceLogs {
		return nil, fmt.Errorf("resourceLogs exceed %d", limits.MaxResourceLogs)
	}
	out := &parsedLogs{ResourceLogs: make([]resourceLogs, 0, len(resources))}
	totalRecords := 0
	for i := range resources {
		rl := resources[i]
		resourceAttrs := []keyValue{}
		if rl.Resource != nil {
			attrs, err := convertJSONAttrs(rl.Resource.Attributes, limits)
			if err != nil {
				return nil, fmt.Errorf("resourceLogs[%d].resource: %w", i, err)
			}
			resourceAttrs = attrs
		}
		if len(rl.ScopeLogs) > limits.MaxScopeLogs {
			return nil, fmt.Errorf("resourceLogs[%d].scopeLogs exceed %d", i, limits.MaxScopeLogs)
		}
		parsedRL := resourceLogs{ResourceAttributes: resourceAttrs, ScopeLogs: make([]scopeLogs, 0, len(rl.ScopeLogs))}
		for j := range rl.ScopeLogs {
			sl := rl.ScopeLogs[j]
			scopeAttrs := []keyValue{}
			if sl.Scope != nil {
				attrs, err := convertJSONAttrs(sl.Scope.Attributes, limits)
				if err != nil {
					return nil, fmt.Errorf("resourceLogs[%d].scopeLogs[%d].scope: %w", i, j, err)
				}
				scopeAttrs = attrs
			}
			if len(sl.LogRecords) > limits.MaxLogRecordsPerScope {
				return nil, fmt.Errorf("resourceLogs[%d].scopeLogs[%d].logRecords exceed %d", i, j, limits.MaxLogRecordsPerScope)
			}
			totalRecords += len(sl.LogRecords)
			if totalRecords > limits.MaxTotalLogRecords {
				return nil, fmt.Errorf("logRecords exceed total limit %d", limits.MaxTotalLogRecords)
			}
			parsedSL := scopeLogs{ScopeAttributes: scopeAttrs, Logs: make([]logRecord, 0, len(sl.LogRecords))}
			for k := range sl.LogRecords {
				rec := sl.LogRecords[k]
				timeNanos, err := parseJSONUint(rec.TimeUnixNano)
				if err != nil {
					return nil, fmt.Errorf("logRecords[%d]: timeUnixNano: %w", k, err)
				}
				obsNanos, err := parseJSONUint(rec.ObservedTimeUnixNano)
				if err != nil {
					return nil, fmt.Errorf("logRecords[%d]: observedTimeUnixNano: %w", k, err)
				}
				attrs, err := convertJSONAttrs(rec.Attributes, limits)
				if err != nil {
					return nil, fmt.Errorf("logRecords[%d]: %w", k, err)
				}
				var body *value
				if rec.Body != nil {
					v, err := convertJSONAny(rec.Body, 1, limits)
					if err != nil {
						return nil, fmt.Errorf("logRecords[%d].body: %w", k, err)
					}
					body = &v
				}
				parsedSL.Logs = append(parsedSL.Logs, logRecord{
					TimeUnixNano: timeNanos, ObservedTimeUnixNano: obsNanos,
					SeverityText: rec.SeverityText, EventName: rec.EventName,
					Body: body, Attributes: attrs,
					TraceID: strings.TrimSpace(rec.TraceID),
					SpanID:  strings.TrimSpace(rec.SpanID),
				})
			}
			parsedRL.ScopeLogs = append(parsedRL.ScopeLogs, parsedSL)
		}
		out.ResourceLogs = append(out.ResourceLogs, parsedRL)
	}
	return out, nil
}
