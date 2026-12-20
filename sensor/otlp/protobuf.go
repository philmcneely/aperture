package otlp

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
)

const (
	protoWireVarint = 0
	protoWire64     = 1
	protoWireBytes  = 2
	protoWire32     = 5
)

type protoReader struct {
	data []byte
	pos  int
}

func (p *protoReader) done() bool { return p.pos >= len(p.data) }

func (p *protoReader) readVarint() (uint64, error) {
	var out uint64
	for shift := uint(0); shift < 64; shift += 7 {
		if p.pos >= len(p.data) {
			return 0, fmt.Errorf("truncated protobuf varint")
		}
		b := p.data[p.pos]
		p.pos++
		if shift == 63 && b > 1 {
			return 0, fmt.Errorf("protobuf varint overflow")
		}
		out |= uint64(b&0x7f) << shift
		if b&0x80 == 0 {
			return out, nil
		}
	}
	return 0, fmt.Errorf("protobuf varint too long")
}

func (p *protoReader) readTag() (field int, wire int, err error) {
	tag, err := p.readVarint()
	if err != nil {
		return 0, 0, err
	}
	field = int(tag >> 3)
	wire = int(tag & 7)
	if field <= 0 || field > 536870911 {
		return 0, 0, fmt.Errorf("invalid protobuf field number")
	}
	if wire != protoWireVarint && wire != protoWire64 && wire != protoWireBytes && wire != protoWire32 {
		return 0, 0, fmt.Errorf("unsupported protobuf wire type %d", wire)
	}
	return field, wire, nil
}

func (p *protoReader) readBytes() ([]byte, error) {
	n, err := p.readVarint()
	if err != nil {
		return nil, err
	}
	if n > uint64(len(p.data)-p.pos) {
		return nil, fmt.Errorf("truncated protobuf bytes field")
	}
	b := p.data[p.pos : p.pos+int(n)]
	p.pos += int(n)
	return b, nil
}

func (p *protoReader) readFixed64() (uint64, error) {
	if len(p.data)-p.pos < 8 {
		return 0, fmt.Errorf("truncated protobuf fixed64")
	}
	var v uint64
	for i := 0; i < 8; i++ {
		v |= uint64(p.data[p.pos+i]) << (8 * uint(i))
	}
	p.pos += 8
	return v, nil
}

func (p *protoReader) readFixed32() (uint32, error) {
	if len(p.data)-p.pos < 4 {
		return 0, fmt.Errorf("truncated protobuf fixed32")
	}
	var v uint32
	for i := 0; i < 4; i++ {
		v |= uint32(p.data[p.pos+i]) << (8 * uint(i))
	}
	p.pos += 4
	return v, nil
}

func (p *protoReader) skip(wire int) error {
	switch wire {
	case protoWireVarint:
		_, err := p.readVarint()
		return err
	case protoWire64:
		_, err := p.readFixed64()
		return err
	case protoWireBytes:
		_, err := p.readBytes()
		return err
	case protoWire32:
		_, err := p.readFixed32()
		return err
	default:
		return fmt.Errorf("unsupported protobuf wire type %d", wire)
	}
}

func parseProtobufLogs(data []byte, limits Limits) (*parsedLogs, error) {
	p := protoReader{data: data}
	out := &parsedLogs{}
	totalRecords := 0
	for !p.done() {
		field, wire, err := p.readTag()
		if err != nil {
			return nil, err
		}
		if field == 1 {
			if wire != protoWireBytes {
				return nil, fmt.Errorf("resourceLogs field wire type invalid")
			}
			if len(out.ResourceLogs) >= limits.MaxResourceLogs {
				return nil, fmt.Errorf("resourceLogs exceed %d", limits.MaxResourceLogs)
			}
			b, err := p.readBytes()
			if err != nil {
				return nil, err
			}
			rl, err := parseProtoResourceLogs(b, limits, &totalRecords)
			if err != nil {
				return nil, fmt.Errorf("resourceLogs[%d]: %w", len(out.ResourceLogs), err)
			}
			out.ResourceLogs = append(out.ResourceLogs, rl)
			continue
		}
		if err := p.skip(wire); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func parseProtoResourceLogs(data []byte, limits Limits, totalRecords *int) (resourceLogs, error) {
	p := protoReader{data: data}
	out := resourceLogs{}
	for !p.done() {
		field, wire, err := p.readTag()
		if err != nil {
			return resourceLogs{}, err
		}
		switch field {
		case 1:
			if wire != protoWireBytes {
				return resourceLogs{}, fmt.Errorf("resource field wire type invalid")
			}
			b, err := p.readBytes()
			if err != nil {
				return resourceLogs{}, err
			}
			attrs, err := parseProtoAttributesMessage(b, 1, limits)
			if err != nil {
				return resourceLogs{}, fmt.Errorf("resource: %w", err)
			}
			out.ResourceAttributes = attrs
		case 2:
			if wire != protoWireBytes {
				return resourceLogs{}, fmt.Errorf("scopeLogs field wire type invalid")
			}
			if len(out.ScopeLogs) >= limits.MaxScopeLogs {
				return resourceLogs{}, fmt.Errorf("scopeLogs exceed %d", limits.MaxScopeLogs)
			}
			b, err := p.readBytes()
			if err != nil {
				return resourceLogs{}, err
			}
			sl, err := parseProtoScopeLogs(b, limits, totalRecords)
			if err != nil {
				return resourceLogs{}, fmt.Errorf("scopeLogs[%d]: %w", len(out.ScopeLogs), err)
			}
			out.ScopeLogs = append(out.ScopeLogs, sl)
		default:
			if err := p.skip(wire); err != nil {
				return resourceLogs{}, err
			}
		}
	}
	return out, nil
}

// parseProtoAttributesMessage parses Resource or InstrumentationScope proto
// messages, collecting repeated KeyValue attributes.
func parseProtoAttributesMessage(data []byte, attrField int, limits Limits) ([]keyValue, error) {
	p := protoReader{data: data}
	var attrs []keyValue
	for !p.done() {
		field, wire, err := p.readTag()
		if err != nil {
			return nil, err
		}
		if field == attrField && wire == protoWireBytes {
			if len(attrs) >= limits.MaxAttributes {
				return nil, fmt.Errorf("attributes exceed %d", limits.MaxAttributes)
			}
			b, err := p.readBytes()
			if err != nil {
				return nil, err
			}
			kv, err := parseProtoKeyValue(b, 1, limits)
			if err != nil {
				return nil, err
			}
			attrs = append(attrs, kv)
			continue
		}
		if err := p.skip(wire); err != nil {
			return nil, err
		}
	}
	return attrs, nil
}

func parseProtoScopeLogs(data []byte, limits Limits, totalRecords *int) (scopeLogs, error) {
	p := protoReader{data: data}
	out := scopeLogs{}
	for !p.done() {
		field, wire, err := p.readTag()
		if err != nil {
			return scopeLogs{}, err
		}
		switch field {
		case 1:
			if wire != protoWireBytes {
				return scopeLogs{}, fmt.Errorf("scope field wire type invalid")
			}
			b, err := p.readBytes()
			if err != nil {
				return scopeLogs{}, err
			}
			attrs, err := parseProtoAttributesMessage(b, 3, limits)
			if err != nil {
				return scopeLogs{}, fmt.Errorf("scope: %w", err)
			}
			out.ScopeAttributes = attrs
		case 2:
			if wire != protoWireBytes {
				return scopeLogs{}, fmt.Errorf("logRecords field wire type invalid")
			}
			if len(out.Logs) >= limits.MaxLogRecordsPerScope {
				return scopeLogs{}, fmt.Errorf("logRecords exceed %d", limits.MaxLogRecordsPerScope)
			}
			if *totalRecords >= limits.MaxTotalLogRecords {
				return scopeLogs{}, fmt.Errorf("logRecords exceed total limit %d", limits.MaxTotalLogRecords)
			}
			b, err := p.readBytes()
			if err != nil {
				return scopeLogs{}, err
			}
			rec, err := parseProtoLogRecord(b, limits)
			if err != nil {
				return scopeLogs{}, fmt.Errorf("logRecords[%d]: %w", len(out.Logs), err)
			}
			out.Logs = append(out.Logs, rec)
			*totalRecords = *totalRecords + 1
		default:
			if err := p.skip(wire); err != nil {
				return scopeLogs{}, err
			}
		}
	}
	return out, nil
}

func parseProtoLogRecord(data []byte, limits Limits) (logRecord, error) {
	p := protoReader{data: data}
	var rec logRecord
	for !p.done() {
		field, wire, err := p.readTag()
		if err != nil {
			return logRecord{}, err
		}
		switch field {
		case 1:
			if wire != protoWire64 {
				return logRecord{}, fmt.Errorf("time_unix_nano wire type invalid")
			}
			rec.TimeUnixNano, err = p.readFixed64()
			if err != nil {
				return logRecord{}, err
			}
		case 11:
			if wire != protoWire64 {
				return logRecord{}, fmt.Errorf("observed_time_unix_nano wire type invalid")
			}
			rec.ObservedTimeUnixNano, err = p.readFixed64()
			if err != nil {
				return logRecord{}, err
			}
		case 3:
			if wire != protoWireBytes {
				return logRecord{}, fmt.Errorf("severity_text wire type invalid")
			}
			b, err := p.readBytes()
			if err != nil {
				return logRecord{}, err
			}
			rec.SeverityText = string(b)
		case 5:
			if wire != protoWireBytes {
				return logRecord{}, fmt.Errorf("body wire type invalid")
			}
			b, err := p.readBytes()
			if err != nil {
				return logRecord{}, err
			}
			v, err := parseProtoAnyValue(b, 1, limits)
			if err != nil {
				return logRecord{}, fmt.Errorf("body: %w", err)
			}
			rec.Body = &v
		case 6:
			if wire != protoWireBytes {
				return logRecord{}, fmt.Errorf("attributes wire type invalid")
			}
			if len(rec.Attributes) >= limits.MaxAttributes {
				return logRecord{}, fmt.Errorf("attributes exceed %d", limits.MaxAttributes)
			}
			b, err := p.readBytes()
			if err != nil {
				return logRecord{}, err
			}
			kv, err := parseProtoKeyValue(b, 1, limits)
			if err != nil {
				return logRecord{}, err
			}
			rec.Attributes = append(rec.Attributes, kv)
		case 9:
			if wire != protoWireBytes {
				return logRecord{}, fmt.Errorf("trace_id wire type invalid")
			}
			b, err := p.readBytes()
			if err != nil {
				return logRecord{}, err
			}
			if len(b) > 64 {
				return logRecord{}, fmt.Errorf("trace_id too long")
			}
			rec.TraceID = hex.EncodeToString(b)
		case 10:
			if wire != protoWireBytes {
				return logRecord{}, fmt.Errorf("span_id wire type invalid")
			}
			b, err := p.readBytes()
			if err != nil {
				return logRecord{}, err
			}
			if len(b) > 32 {
				return logRecord{}, fmt.Errorf("span_id too long")
			}
			rec.SpanID = hex.EncodeToString(b)
		case 12:
			if wire != protoWireBytes {
				return logRecord{}, fmt.Errorf("event_name wire type invalid")
			}
			b, err := p.readBytes()
			if err != nil {
				return logRecord{}, err
			}
			rec.EventName = string(b)
		default:
			if err := p.skip(wire); err != nil {
				return logRecord{}, err
			}
		}
	}
	return rec, nil
}

func parseProtoKeyValue(data []byte, depth int, limits Limits) (keyValue, error) {
	p := protoReader{data: data}
	var out keyValue
	var valueSet bool
	for !p.done() {
		field, wire, err := p.readTag()
		if err != nil {
			return keyValue{}, err
		}
		switch field {
		case 1:
			if wire != protoWireBytes {
				return keyValue{}, fmt.Errorf("attribute key wire type invalid")
			}
			b, err := p.readBytes()
			if err != nil {
				return keyValue{}, err
			}
			out.Key = string(b)
		case 2:
			if wire != protoWireBytes {
				return keyValue{}, fmt.Errorf("attribute value wire type invalid")
			}
			b, err := p.readBytes()
			if err != nil {
				return keyValue{}, err
			}
			v, err := parseProtoAnyValue(b, depth, limits)
			if err != nil {
				return keyValue{}, err
			}
			out.Value = v
			valueSet = true
		default:
			if err := p.skip(wire); err != nil {
				return keyValue{}, err
			}
		}
	}
	if out.Key == "" || len(out.Key) > 200 {
		return keyValue{}, fmt.Errorf("attribute key required, max 200 chars")
	}
	if !valueSet {
		return keyValue{}, fmt.Errorf("attribute %q missing value", out.Key)
	}
	return out, nil
}

func parseProtoAnyValue(data []byte, depth int, limits Limits) (value, error) {
	if depth > limits.MaxValueDepth {
		return value{}, fmt.Errorf("anyValue nesting exceeds %d", limits.MaxValueDepth)
	}
	p := protoReader{data: data}
	var out value
	set := 0
	for !p.done() {
		field, wire, err := p.readTag()
		if err != nil {
			return value{}, err
		}
		switch field {
		case 1:
			if wire != protoWireBytes {
				return value{}, fmt.Errorf("string_value wire type invalid")
			}
			b, err := p.readBytes()
			if err != nil {
				return value{}, err
			}
			out = strValue(string(b))
			set++
		case 2:
			if wire != protoWireVarint {
				return value{}, fmt.Errorf("bool_value wire type invalid")
			}
			v, err := p.readVarint()
			if err != nil {
				return value{}, err
			}
			out = boolValue(v != 0)
			set++
		case 3:
			if wire != protoWireVarint {
				return value{}, fmt.Errorf("int_value wire type invalid")
			}
			v, err := p.readVarint()
			if err != nil {
				return value{}, err
			}
			out = intValue(int64(v))
			set++
		case 4:
			if wire != protoWire64 {
				return value{}, fmt.Errorf("double_value wire type invalid")
			}
			bits, err := p.readFixed64()
			if err != nil {
				return value{}, err
			}
			out = floatFromBits(bits)
			set++
		case 5:
			if wire != protoWireBytes {
				return value{}, fmt.Errorf("array_value wire type invalid")
			}
			b, err := p.readBytes()
			if err != nil {
				return value{}, err
			}
			arr, err := parseProtoArray(b, depth, limits)
			if err != nil {
				return value{}, err
			}
			out = value{Kind: valueArray, Array: arr}
			set++
		case 6:
			if wire != protoWireBytes {
				return value{}, fmt.Errorf("kvlist_value wire type invalid")
			}
			b, err := p.readBytes()
			if err != nil {
				return value{}, err
			}
			kv, err := parseProtoKvlist(b, depth, limits)
			if err != nil {
				return value{}, err
			}
			out = value{Kind: valueKV, KV: kv}
			set++
		case 7:
			if wire != protoWireBytes {
				return value{}, fmt.Errorf("bytes_value wire type invalid")
			}
			b, err := p.readBytes()
			if err != nil {
				return value{}, err
			}
			out = value{Kind: valueBytes, Str: base64.StdEncoding.EncodeToString(b)}
			set++
		default:
			if err := p.skip(wire); err != nil {
				return value{}, err
			}
		}
	}
	if set == 0 {
		return value{}, fmt.Errorf("anyValue has no recognized value")
	}
	if set > 1 {
		return value{}, fmt.Errorf("anyValue sets multiple value variants")
	}
	return out, nil
}

func parseProtoArray(data []byte, depth int, limits Limits) ([]value, error) {
	if depth > limits.MaxValueDepth {
		return nil, fmt.Errorf("anyValue nesting exceeds %d", limits.MaxValueDepth)
	}
	p := protoReader{data: data}
	var out []value
	for !p.done() {
		field, wire, err := p.readTag()
		if err != nil {
			return nil, err
		}
		if field == 1 && wire == protoWireBytes {
			if len(out) >= limits.MaxArrayValues {
				return nil, fmt.Errorf("arrayValue exceeds %d values", limits.MaxArrayValues)
			}
			b, err := p.readBytes()
			if err != nil {
				return nil, err
			}
			v, err := parseProtoAnyValue(b, depth+1, limits)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
			continue
		}
		if err := p.skip(wire); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func parseProtoKvlist(data []byte, depth int, limits Limits) ([]keyValue, error) {
	if depth > limits.MaxValueDepth {
		return nil, fmt.Errorf("anyValue nesting exceeds %d", limits.MaxValueDepth)
	}
	p := protoReader{data: data}
	var out []keyValue
	for !p.done() {
		field, wire, err := p.readTag()
		if err != nil {
			return nil, err
		}
		if field == 1 && wire == protoWireBytes {
			if len(out) >= limits.MaxArrayValues {
				return nil, fmt.Errorf("kvlistValue exceeds %d values", limits.MaxArrayValues)
			}
			b, err := p.readBytes()
			if err != nil {
				return nil, err
			}
			kv, err := parseProtoKeyValue(b, depth+1, limits)
			if err != nil {
				return nil, err
			}
			out = append(out, kv)
			continue
		}
		if err := p.skip(wire); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func appendProtoVarint(dst []byte, v uint64) []byte {
	for v >= 0x80 {
		dst = append(dst, byte(v)|0x80)
		v >>= 7
	}
	return append(dst, byte(v))
}

func appendProtoTag(dst []byte, field, wire int) []byte {
	return appendProtoVarint(dst, uint64(field<<3|wire))
}

func appendProtoBytesField(dst []byte, field int, b []byte) []byte {
	dst = appendProtoTag(dst, field, protoWireBytes)
	dst = appendProtoVarint(dst, uint64(len(b)))
	return append(dst, b...)
}

// encodePartialSuccessProto encodes ExportLogsServiceResponse with
// partial_success.rejected_log_records and error_message.
func encodePartialSuccessProto(rejected int64, message string) []byte {
	inner := appendProtoTag(nil, 1, protoWireVarint)
	inner = appendProtoVarint(inner, uint64(rejected))
	if message != "" {
		inner = appendProtoBytesField(inner, 2, []byte(message))
	}
	return appendProtoBytesField(nil, 1, inner)
}
