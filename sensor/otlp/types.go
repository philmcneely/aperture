// Package otlp implements a loopback OTLP/HTTP logs collector that maps
// standard GenAI/tool telemetry into Aperture schema v2 sessions/events and
// appends redacted records to the private local spool. Raw log bodies are
// never persisted.
package otlp

import (
	"fmt"
	"math"
)

const (
	HardMaxCompressedBytes    int64 = 4 * 1024 * 1024
	HardMaxDecompressedBytes  int64 = 4 * 1024 * 1024
	HardMaxResourceLogs             = 50
	HardMaxScopeLogs                = 50
	HardMaxLogRecordsPerScope       = 500
	HardMaxTotalLogRecords          = 2000
	HardMaxAttributes               = 50
	HardMaxArrayValues              = 50
	HardMaxValueDepth               = 6
	HardMaxJSONDepth                = 64
)

// Limits bounds request decoding and AnyValue nesting. Zero values use the
// documented hard defaults; values above hard limits are rejected.
type Limits struct {
	MaxCompressedBytes    int64
	MaxDecompressedBytes  int64
	MaxResourceLogs       int
	MaxScopeLogs          int
	MaxLogRecordsPerScope int
	MaxTotalLogRecords    int
	MaxAttributes         int
	MaxArrayValues        int
	MaxValueDepth         int
	MaxJSONDepth          int
}

func DefaultLimits() Limits {
	return Limits{
		MaxCompressedBytes:    HardMaxCompressedBytes,
		MaxDecompressedBytes:  HardMaxDecompressedBytes,
		MaxResourceLogs:       HardMaxResourceLogs,
		MaxScopeLogs:          HardMaxScopeLogs,
		MaxLogRecordsPerScope: HardMaxLogRecordsPerScope,
		MaxTotalLogRecords:    HardMaxTotalLogRecords,
		MaxAttributes:         HardMaxAttributes,
		MaxArrayValues:        HardMaxArrayValues,
		MaxValueDepth:         HardMaxValueDepth,
		MaxJSONDepth:          HardMaxJSONDepth,
	}
}

func normalizeLimits(l Limits) (Limits, error) {
	d := DefaultLimits()
	setInt := func(dst *int, v, hard int, name string) error {
		if v == 0 {
			*dst = hard
			return nil
		}
		if v < 1 || v > hard {
			return fmt.Errorf("otlp: %s must be 1..%d", name, hard)
		}
		*dst = v
		return nil
	}
	setInt64 := func(dst *int64, v, hard int64, name string) error {
		if v == 0 {
			*dst = hard
			return nil
		}
		if v < 1 || v > hard {
			return fmt.Errorf("otlp: %s must be 1..%d", name, hard)
		}
		*dst = v
		return nil
	}
	if err := setInt64(&l.MaxCompressedBytes, l.MaxCompressedBytes, d.MaxCompressedBytes, "maxCompressedBytes"); err != nil {
		return Limits{}, err
	}
	if err := setInt64(&l.MaxDecompressedBytes, l.MaxDecompressedBytes, d.MaxDecompressedBytes, "maxDecompressedBytes"); err != nil {
		return Limits{}, err
	}
	if err := setInt(&l.MaxResourceLogs, l.MaxResourceLogs, d.MaxResourceLogs, "maxResourceLogs"); err != nil {
		return Limits{}, err
	}
	if err := setInt(&l.MaxScopeLogs, l.MaxScopeLogs, d.MaxScopeLogs, "maxScopeLogs"); err != nil {
		return Limits{}, err
	}
	if err := setInt(&l.MaxLogRecordsPerScope, l.MaxLogRecordsPerScope, d.MaxLogRecordsPerScope, "maxLogRecordsPerScope"); err != nil {
		return Limits{}, err
	}
	if err := setInt(&l.MaxTotalLogRecords, l.MaxTotalLogRecords, d.MaxTotalLogRecords, "maxTotalLogRecords"); err != nil {
		return Limits{}, err
	}
	if err := setInt(&l.MaxAttributes, l.MaxAttributes, d.MaxAttributes, "maxAttributes"); err != nil {
		return Limits{}, err
	}
	if err := setInt(&l.MaxArrayValues, l.MaxArrayValues, d.MaxArrayValues, "maxArrayValues"); err != nil {
		return Limits{}, err
	}
	if err := setInt(&l.MaxValueDepth, l.MaxValueDepth, d.MaxValueDepth, "maxValueDepth"); err != nil {
		return Limits{}, err
	}
	if err := setInt(&l.MaxJSONDepth, l.MaxJSONDepth, d.MaxJSONDepth, "maxJSONDepth"); err != nil {
		return Limits{}, err
	}
	return l, nil
}

type valueKind uint8

const (
	valueEmpty valueKind = iota
	valueString
	valueBool
	valueInt
	valueDouble
	valueBytes
	valueArray
	valueKV
)

type value struct {
	Kind   valueKind
	Str    string
	Bool   bool
	Int    int64
	Double float64
	Array  []value
	KV     []keyValue
}

type keyValue struct {
	Key   string
	Value value
}

type logRecord struct {
	TimeUnixNano         uint64
	ObservedTimeUnixNano uint64
	SeverityText         string
	EventName            string
	Body                 *value
	Attributes           []keyValue
	TraceID              string
	SpanID               string
}

type scopeLogs struct {
	ScopeAttributes []keyValue
	Logs            []logRecord
}

type resourceLogs struct {
	ResourceAttributes []keyValue
	ScopeLogs          []scopeLogs
}

type parsedLogs struct {
	ResourceLogs []resourceLogs
}

func boolValue(b bool) value  { return value{Kind: valueBool, Bool: b} }
func intValue(n int64) value  { return value{Kind: valueInt, Int: n} }
func strValue(s string) value { return value{Kind: valueString, Str: s} }

func floatFromBits(bits uint64) value {
	return value{Kind: valueDouble, Double: math.Float64frombits(bits)}
}
