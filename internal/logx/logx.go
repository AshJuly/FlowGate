package logx

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"sync"
	"time"
)

// Entry represents a single structured log line for API and WebUI consumption.
// Level is always normalized to one of: "error", "warn", "info", "debug".
type Entry struct {
	Time      string `json:"time,omitempty"`
	Level     string `json:"level"`
	Component string `json:"component,omitempty"`
	Message   string `json:"msg"`
	Raw       string `json:"raw"`
}

var (
	mu     sync.RWMutex
	logger = newLogger(os.Stdout)
)

func newLogger(w io.Writer) *slog.Logger {
	h := slog.NewJSONHandler(w, &slog.HandlerOptions{
		Level: slog.LevelDebug,
		ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
			if a.Key == slog.TimeKey {
				if t, ok := a.Value.Any().(time.Time); ok {
					a.Value = slog.StringValue(t.Format(time.RFC3339))
				}
			}
			return a
		},
	})
	return slog.New(h)
}

// SetOutput redirects structured log output (used by tests or custom writers).
func SetOutput(w io.Writer) {
	if w == nil {
		w = os.Stdout
	}
	mu.Lock()
	logger = newLogger(w)
	mu.Unlock()
}

func emit(level slog.Level, component, msg string, attrs ...any) {
	mu.RLock()
	l := logger
	mu.RUnlock()
	args := make([]any, 0, len(attrs)+2)
	if component != "" {
		args = append(args, "component", component)
	}
	args = append(args, attrs...)
	l.Log(context.Background(), level, msg, args...)
}

func Debug(component, msg string, attrs ...any) { emit(slog.LevelDebug, component, msg, attrs...) }
func Info(component, msg string, attrs ...any)  { emit(slog.LevelInfo, component, msg, attrs...) }
func Warn(component, msg string, attrs ...any)  { emit(slog.LevelWarn, component, msg, attrs...) }
func Error(component, msg string, attrs ...any) { emit(slog.LevelError, component, msg, attrs...) }

// NormalizeLevel maps explicit level tokens to one of error/warn/info/debug.
func NormalizeLevel(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "error", "err", "fatal", "panic", "dpanic":
		return "error"
	case "warn", "warning", "wrn":
		return "warn"
	case "debug", "dbg", "trace":
		return "debug"
	default:
		return "info"
	}
}

// ParseLine parses a single structured log line (FlowGate JSONL or mihomo logfmt)
// using ONLY explicit structured level fields — never guessing levels from message text.
func ParseLine(line string, source string) Entry {
	raw := strings.TrimRight(line, "\r\n")
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return Entry{Level: "info", Message: "", Raw: raw}
	}

	// 1. FlowGate structured JSON line (slog JSONHandler)
	if strings.HasPrefix(trimmed, "{") && strings.HasSuffix(trimmed, "}") {
		var obj map[string]any
		if err := json.Unmarshal([]byte(trimmed), &obj); err == nil {
			if lvlVal, ok := obj["level"].(string); ok && lvlVal != "" {
				ts, _ := obj["time"].(string)
				comp, _ := obj["component"].(string)
				msg, _ := obj["msg"].(string)
				var extras []string
				for k, v := range obj {
					switch k {
					case "time", "level", "component", "msg":
						continue
					default:
						extras = append(extras, fmt.Sprintf("%s=%v", k, v))
					}
				}
				if len(extras) > 0 {
					// Deterministic ordering for readability
					sortStrings(extras)
					if msg != "" {
						msg = msg + " (" + strings.Join(extras, ", ") + ")"
					} else {
						msg = strings.Join(extras, ", ")
					}
				}
				return Entry{
					Time:      ts,
					Level:     NormalizeLevel(lvlVal),
					Component: comp,
					Message:   msg,
					Raw:       raw,
				}
			}
		}
	}

	// 2. Mihomo logfmt line: time="..." level=warning msg="..."
	if fields := parseLogfmt(trimmed); fields != nil {
		if lvlVal, ok := fields["level"]; ok && lvlVal != "" {
			lvl := NormalizeLevel(lvlVal)
			msg := fields["msg"]
			if msg == "" {
				msg = raw
			}
			// Known harmless Android/ROM captive-portal direct DNS probe noise on web-redir
			if source == "core" && lvl == "warn" &&
				strings.Contains(msg, "dial DIRECT") &&
				strings.Contains(msg, "web-redir") &&
				strings.Contains(msg, "dns resolve failed") {
				lvl = "debug"
			}
			return Entry{
				Time:      fields["time"],
				Level:     lvl,
				Component: source,
				Message:   msg,
				Raw:       raw,
			}
		}
	}

	// 3. Unstructured fallback (shell boot lines / rules dump): always "info", never text-guessed.
	return Entry{
		Level:     "info",
		Component: source,
		Message:   raw,
		Raw:       raw,
	}
}

// ParseLines parses multi-line log text into structured entries, filtering empty/loopback noise.
func ParseLines(text string, source string) []Entry {
	trimmed := strings.TrimSpace(text)
	if trimmed == "" || trimmed == "（暂无日志）" {
		return []Entry{}
	}
	rawLines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	out := make([]Entry, 0, len(rawLines))
	for _, line := range rawLines {
		if strings.TrimSpace(line) == "" {
			continue
		}
		if source == "core" && strings.Contains(line, "reject loopback connection") {
			continue
		}
		out = append(out, ParseLine(line, source))
	}
	return out
}

// parseLogfmt extracts top-level key=value or key="quoted value" pairs from logfmt lines.
func parseLogfmt(s string) map[string]string {
	if !strings.Contains(s, "level=") {
		return nil
	}
	res := make(map[string]string, 4)
	i := 0
	n := len(s)
	for i < n {
		for i < n && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		if i >= n {
			break
		}
		kStart := i
		for i < n && s[i] != '=' && s[i] != ' ' && s[i] != '\t' {
			i++
		}
		if i >= n || s[i] != '=' {
			// Skip non-kv token
			for i < n && s[i] != ' ' && s[i] != '\t' {
				i++
			}
			continue
		}
		key := s[kStart:i]
		i++ // skip '='
		if i >= n {
			res[key] = ""
			break
		}
		var val string
		if s[i] == '"' {
			i++
			var b strings.Builder
			for i < n {
				if s[i] == '\\' && i+1 < n {
					next := s[i+1]
					switch next {
					case '"', '\\':
						b.WriteByte(next)
					case 'n':
						b.WriteByte('\n')
					case 't':
						b.WriteByte('\t')
					default:
						b.WriteByte('\\')
						b.WriteByte(next)
					}
					i += 2
					continue
				}
				if s[i] == '"' {
					i++
					break
				}
				b.WriteByte(s[i])
				i++
			}
			val = b.String()
		} else {
			vStart := i
			for i < n && s[i] != ' ' && s[i] != '\t' {
				i++
			}
			val = s[vStart:i]
		}
		res[key] = val
	}
	if len(res) == 0 {
		return nil
	}
	return res
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}
