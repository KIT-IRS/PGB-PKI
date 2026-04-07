package main

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"sort"
	"strconv"
	"strings"
)

type logLevel int

const (
	levelDebug logLevel = iota
	levelInfo
	levelWarn
	levelError
)

type LogField struct {
	Key   string
	Value any
}

type eventLogger struct {
	minLevel logLevel
	asJSON   bool
}

var structuredLogger = newEventLoggerFromEnv()

func newEventLoggerFromEnv() *eventLogger {
	return &eventLogger{
		minLevel: parseLogLevel(os.Getenv("LOG_LEVEL")),
		asJSON:   strings.EqualFold(os.Getenv("LOG_FORMAT"), "json"),
	}
}

func parseLogLevel(value string) logLevel {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "debug":
		return levelDebug
	case "warn":
		return levelWarn
	case "error":
		return levelError
	default:
		return levelInfo
	}
}

func F(key string, value any) LogField {
	return LogField{Key: key, Value: value}
}

func LogDebug(node string, component string, event string, fields ...LogField) {
	structuredLogger.log(levelDebug, node, component, event, fields...)
}

func LogInfo(node string, component string, event string, fields ...LogField) {
	structuredLogger.log(levelInfo, node, component, event, fields...)
}

func LogWarn(node string, component string, event string, fields ...LogField) {
	structuredLogger.log(levelWarn, node, component, event, fields...)
}

func LogError(node string, component string, event string, fields ...LogField) {
	structuredLogger.log(levelError, node, component, event, fields...)
}

func (l *eventLogger) log(level logLevel, node string, component string, event string, fields ...LogField) {
	if l == nil || level < l.minLevel {
		return
	}

	record := map[string]any{
		"level":     level.String(),
		"component": component,
		"event":     event,
	}
	if node != "" {
		record["node"] = node
	}
	for _, field := range fields {
		if field.Key == "" {
			continue
		}
		record[field.Key] = field.Value
	}

	if l.asJSON {
		line, err := json.Marshal(record)
		if err != nil {
			log.Printf("level=ERROR component=logging event=marshal_failed error=%q fallback_event=%q", err.Error(), event)
			return
		}
		log.Print(string(line))
		return
	}

	keys := make([]string, 0, len(record))
	for key := range record {
		keys = append(keys, key)
	}
	sort.Strings(keys)

	parts := make([]string, 0, len(keys))
	for _, key := range keys {
		parts = append(parts, fmt.Sprintf("%s=%s", key, formatLogValue(record[key])))
	}
	log.Print(strings.Join(parts, " "))
}

func formatLogValue(value any) string {
	switch v := value.(type) {
	case nil:
		return "null"
	case string:
		if v == "" {
			return `""`
		}
		if strings.ContainsAny(v, " \t\n\r=\"") {
			return strconv.Quote(v)
		}
		return v
	case bool:
		if v {
			return "true"
		}
		return "false"
	default:
		return fmt.Sprintf("%v", v)
	}
}

func (level logLevel) String() string {
	switch level {
	case levelDebug:
		return "DEBUG"
	case levelWarn:
		return "WARN"
	case levelError:
		return "ERROR"
	default:
		return "INFO"
	}
}

func (s *TssServer) logDebug(component string, event string, fields ...LogField) {
	LogDebug(s.nodeName, component, event, fields...)
}

func (s *TssServer) logInfo(component string, event string, fields ...LogField) {
	LogInfo(s.nodeName, component, event, fields...)
}

func (s *TssServer) logWarn(component string, event string, fields ...LogField) {
	LogWarn(s.nodeName, component, event, fields...)
}

func (s *TssServer) logError(component string, event string, fields ...LogField) {
	LogError(s.nodeName, component, event, fields...)
}
