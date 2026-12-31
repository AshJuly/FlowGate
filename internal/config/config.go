package config

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	DefaultDataDir   = "/data/adb/ashflow"
	DefaultModuleDir = "/data/adb/modules/ashflow"

	DefaultModuleID   = "ashflow"
	DefaultModuleName = "FlowGate 分流代理"
	DefaultVersion    = "2.8.1"
	DefaultAuthor     = "AshJuly"

	MixedPort      = 17890
	TProxyPort     = 17893
	RedirPort      = 17894
	WebRedirPort   = 17895
	ControllerPort = 19090
	DNSPort        = 1053
	DefaultPanel   = 8077
	CoreGID        = 3005 // Android AID_NET_ADMIN: isolates mihomo sockets from netd (0:0 / 1051:1051)
	FwMark         = "0x2023"
	RouteTable     = "20230"
)

var DefaultDomains = []string{
	"github.com",
	"x.com",
	"youtube.com",
	"www.google.com.hk",
}

func init() {
	if os.PathSeparator == '/' {
		cur := os.Getenv("PATH")
		for _, p := range []string{"/system/bin", "/system/xbin", "/vendor/bin", "/product/bin"} {
			if !strings.Contains(cur, p) {
				if cur == "" {
					cur = p
				} else {
					cur = cur + ":" + p
				}
			}
		}
		_ = os.Setenv("PATH", cur)
		// Ensure Go's static binary (CGO_ENABLED=0) trusts the bundled Mozilla CA roots on Android.
		if strings.TrimSpace(os.Getenv("SSL_CERT_FILE")) == "" {
			caPath := filepath.Join(ModuleDir(), "etc", "cacert.pem")
			if _, err := os.Stat(caPath); err == nil {
				_ = os.Setenv("SSL_CERT_FILE", caPath)
			}
		}
	}
}

type PanelConfig struct {
	Enabled bool   `json:"enabled"`
	Bind    string `json:"bind"`
	Port    int    `json:"port"`
	Token   string `json:"token"`
}

type SubMeta struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Filename   string `json:"filename,omitempty"`
	URL        string `json:"url,omitempty"`
	SourceFile string `json:"source_file,omitempty"`
	Format     string `json:"format"`
	Count      int    `json:"count"`
	UpdatedAt   string `json:"updated_at"`
	UserInfo    string `json:"user_info,omitempty"`
	LastError   string `json:"last_error,omitempty"`
	LastErrorAt string `json:"last_error_at,omitempty"`
	Active      bool   `json:"active,omitempty"`
}

type Config struct {
	ConfigVersion      int       `json:"config_version"`
	Enabled            bool      `json:"enabled"`
	AppRoutingMode     string    `json:"app_routing_mode,omitempty"` // "selected" (default) or "bypass"
	SelectedPackages   []string  `json:"selected_packages"`
	DomainProxyEnabled bool      `json:"domain_proxy_enabled"`
	DomainRules        []string  `json:"domain_rules"`
	DirectDomainRules  []string  `json:"direct_domain_rules,omitempty"`
	RejectDomainRules  []string  `json:"reject_domain_rules,omitempty"`
	IPv6               bool      `json:"ipv6"`
	DNSIntercept       bool      `json:"dns_intercept"`
	MemoryProfile      string    `json:"memory_profile"` // "low", "balanced", "high"
	UseSystemProxy     bool      `json:"use_system_proxy"`
	BypassSystemProxy  bool      `json:"bypass_system_proxy"`
	ActiveSubID           string    `json:"active_sub"`
	SelectedNode          string    `json:"node"`
	FavoriteNodes         []string  `json:"favorite_nodes,omitempty"`
	SubAutoUpdateDisabled bool      `json:"sub_auto_update_disabled,omitempty"`
	SubAutoUpdateHours    int       `json:"sub_auto_update_hours,omitempty"`
	AutoSelectEnabled     bool      `json:"auto_select_enabled"`
	AutoSelectIntervalMin int       `json:"auto_select_interval_min"`
	AutoSelectThresholdMs int       `json:"auto_select_threshold_ms"`
	PinCurrentNode        bool      `json:"pin_current_node"`
	ControllerSecret      string    `json:"controller_secret"`
	PanelEnabled       bool      `json:"panel_enabled"`
	PanelBind          string    `json:"panel_bind"`
	PanelPort          int       `json:"panel_port"`
	PanelToken         string    `json:"panel_token"`
	Subs               []SubMeta `json:"subs"`
}

type ModuleMeta struct {
	ID      string
	Name    string
	Version string
	Author  string
}

func DataDir() string {
	if v := strings.TrimSpace(os.Getenv("ASHFLOW_DATA_DIR")); v != "" {
		return v
	}
	return DefaultDataDir
}

func ModuleDir() string {
	if v := strings.TrimSpace(os.Getenv("ASHFLOW_MODULE_DIR")); v != "" {
		return v
	}
	if exe, err := os.Executable(); err == nil {
		dir := filepath.Dir(filepath.Dir(exe))
		if _, err := os.Stat(filepath.Join(dir, "module.prop")); err == nil {
			return dir
		}
	}
	return DefaultModuleDir
}

func ConfigPath() string { return filepath.Join(DataDir(), "config.json") }
func RuntimeDir() string { return filepath.Join(DataDir(), "runtime") }
func SubsDir() string    { return filepath.Join(DataDir(), "subs") }
func JobsDir() string    { return filepath.Join(RuntimeDir(), "jobs") }
func OpLockPath() string { return filepath.Join(RuntimeDir(), "op.lock") }

// RandomHex 生成随机十六进制串；随机源失败时重试，仍失败则 panic，绝不返回可预测常量。
func RandomHex(nBytes int) string {
	b := make([]byte, nBytes)
	var err error
	for i := 0; i < 3; i++ {
		if _, err = rand.Read(b); err == nil {
			return hex.EncodeToString(b)
		}
	}
	panic("crypto/rand 不可用，拒绝生成可预测的 token/secret: " + err.Error())
}

// ValidDomain 校验域名规则输入，拒绝能改写 mihomo 规则语义的字符（逗号/空格/斜杠等）。
func ValidDomain(d string) bool {
	if len(d) < 4 || len(d) > 253 || !strings.Contains(d, ".") {
		return false
	}
	labels := strings.Split(d, ".")
	for i, lb := range labels {
		if lb == "" || len(lb) > 63 || strings.HasPrefix(lb, "-") || strings.HasSuffix(lb, "-") {
			return false
		}
		for _, r := range lb {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
		if i == len(labels)-1 { // TLD 至少 2 位且不能全数字
			if len(lb) < 2 {
				return false
			}
			allDigit := true
			for _, r := range lb {
				if r < '0' || r > '9' {
					allDigit = false
				}
			}
			if allDigit {
				return false
			}
		}
	}
	return true
}

func DefaultConfig() *Config {
	return &Config{
		ConfigVersion:      2,
		Enabled:            false,
		SelectedPackages:   []string{},
		DomainProxyEnabled: false,
		DomainRules:        append([]string{}, DefaultDomains...),
		IPv6:               false,
		DNSIntercept:       true,
		MemoryProfile:      "balanced",
		UseSystemProxy:        false,
		BypassSystemProxy:     true,
		SelectedNode:          "自动选择",
		FavoriteNodes:         []string{},
		SubAutoUpdateDisabled: false,
		SubAutoUpdateHours:    24,
		AutoSelectEnabled:     true,
		AutoSelectIntervalMin: 5,
		AutoSelectThresholdMs: 800,
		PinCurrentNode:        false,
		ControllerSecret:      RandomHex(16),
		PanelEnabled:       true,
		PanelBind:          "0.0.0.0",
		PanelPort:          DefaultPanel,
		PanelToken:         RandomHex(16),
		Subs:               []SubMeta{},
	}
}

func (c *Config) PanelInfo() PanelConfig {
	return PanelConfig{
		Enabled: c.PanelEnabled,
		Bind:    c.PanelBind,
		Port:    c.PanelPort,
		Token:   c.PanelToken,
	}
}

func Normalize(c *Config) {
	if c.ConfigVersion <= 0 {
		c.ConfigVersion = 2
	}
	if c.SelectedPackages == nil {
		c.SelectedPackages = []string{}
	}
	if c.DomainRules == nil {
		c.DomainRules = append([]string{}, DefaultDomains...)
	}
	if c.Subs == nil {
		c.Subs = []SubMeta{}
	}
	if c.PanelBind == "" {
		c.PanelBind = "0.0.0.0"
	}
	if c.PanelPort <= 0 || c.PanelPort > 65535 {
		c.PanelPort = DefaultPanel
	}
	if c.PanelToken == "" {
		c.PanelToken = RandomHex(16)
	}
	if c.ControllerSecret == "" {
		c.ControllerSecret = RandomHex(16)
	}
	switch c.MemoryProfile {
	case "low", "balanced", "high":
	default:
		c.MemoryProfile = "balanced"
	}
	if c.AutoSelectIntervalMin <= 0 {
		c.AutoSelectIntervalMin = 5
	} else if c.AutoSelectIntervalMin > 60 {
		c.AutoSelectIntervalMin = 60
	}
	if c.AutoSelectThresholdMs <= 0 {
		c.AutoSelectThresholdMs = 800
	} else if c.AutoSelectThresholdMs < 100 {
		c.AutoSelectThresholdMs = 100
	} else if c.AutoSelectThresholdMs > 5000 {
		c.AutoSelectThresholdMs = 5000
	}

	if c.AppRoutingMode != "bypass" {
		c.AppRoutingMode = "selected"
	}
	switch c.SubAutoUpdateHours {
	case 12, 24, 72:
	default:
		c.SubAutoUpdateHours = 24
	}
	if len(c.FavoriteNodes) == 0 {
		c.FavoriteNodes = []string{}
	} else {
		fSeen := make(map[string]struct{}, len(c.FavoriteNodes))
		cleanFav := make([]string, 0, len(c.FavoriteNodes))
		for _, fn := range c.FavoriteNodes {
			fn = strings.TrimSpace(fn)
			if fn == "" {
				continue
			}
			if _, ok := fSeen[fn]; !ok {
				fSeen[fn] = struct{}{}
				cleanFav = append(cleanFav, fn)
			}
		}
		c.FavoriteNodes = cleanFav
	}

	seen := make(map[string]struct{}, len(c.SelectedPackages))
	cleanPkgs := make([]string, 0, len(c.SelectedPackages))
	for _, p := range c.SelectedPackages {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if _, ok := seen[p]; !ok {
			seen[p] = struct{}{}
			cleanPkgs = append(cleanPkgs, p)
		}
	}
	c.SelectedPackages = cleanPkgs

	c.RejectDomainRules = cleanDomainSlice(c.RejectDomainRules, nil)
	taken := make(map[string]struct{}, len(c.RejectDomainRules)+len(c.DirectDomainRules))
	for _, d := range c.RejectDomainRules {
		taken[d] = struct{}{}
	}
	c.DirectDomainRules = cleanDomainSlice(c.DirectDomainRules, taken)
	for _, d := range c.DirectDomainRules {
		taken[d] = struct{}{}
	}
	c.DomainRules = cleanDomainSlice(c.DomainRules, taken)
}

func cleanDomainSlice(in []string, exclude map[string]struct{}) []string {
	if len(in) == 0 {
		return []string{}
	}
	dSeen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, d := range in {
		d = strings.ToLower(strings.TrimSpace(d))
		d = strings.TrimLeft(d, "+*.")
		d = strings.TrimRight(d, ".")
		if !ValidDomain(d) {
			continue
		}
		if exclude != nil {
			if _, skip := exclude[d]; skip {
				continue
			}
		}
		if _, ok := dSeen[d]; !ok {
			dSeen[d] = struct{}{}
			out = append(out, d)
		}
	}
	return out
}

// EffectiveSubAutoUpdateInterval returns the configured automatic subscription refresh interval,
// or 0 when automatic subscription refresh is disabled.
func (c *Config) EffectiveSubAutoUpdateInterval() time.Duration {
	if c == nil || c.SubAutoUpdateDisabled {
		return 0
	}
	switch c.SubAutoUpdateHours {
	case 12, 24, 72:
		return time.Duration(c.SubAutoUpdateHours) * time.Hour
	default:
		return 24 * time.Hour
	}
}

// IsBypassAppMode reports whether SelectedPackages acts as a domestic-direct bypass list
// while all other installed non-system user apps are proxied.
func (c *Config) IsBypassAppMode() bool {
	return c != nil && c.AppRoutingMode == "bypass"
}

// HasWebDomainRules reports whether web-redir domain sniffing should be active.
func (c *Config) HasWebDomainRules() bool {
	return c != nil && c.DomainProxyEnabled &&
		(len(c.DomainRules) > 0 || len(c.DirectDomainRules) > 0 || len(c.RejectDomainRules) > 0)
}

func EnsureDirs() error {
	for _, d := range []string{DataDir(), RuntimeDir(), SubsDir(), JobsDir()} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
	}
	return nil
}

func Load() (*Config, error) {
	if err := EnsureDirs(); err != nil {
		return nil, err
	}
	path := ConfigPath()
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			cfg := DefaultConfig()
			if saveErr := Save(cfg); saveErr != nil {
				return cfg, saveErr
			}
			return cfg, nil
		}
		return nil, err
	}

	cfg := DefaultConfig()
	if err := json.Unmarshal(raw, cfg); err != nil {
		return nil, err
	}

	var compat struct {
		ActiveSubID       string       `json:"active_sub_id"`
		SelectedNode      string       `json:"selected_node"`
		DNSIntercept      *bool        `json:"dns_intercept"`
		AutoSelectEnabled *bool        `json:"auto_select_enabled"`
		Panel             *PanelConfig `json:"panel"`
		PanelEnabled      *bool        `json:"panel_enabled"`
	}
	if err := json.Unmarshal(raw, &compat); err == nil {
		if cfg.ActiveSubID == "" && compat.ActiveSubID != "" {
			cfg.ActiveSubID = compat.ActiveSubID
		}
		if (cfg.SelectedNode == "" || cfg.SelectedNode == "自动选择") && compat.SelectedNode != "" {
			cfg.SelectedNode = compat.SelectedNode
		}
		if compat.DNSIntercept == nil {
			cfg.DNSIntercept = true
		}
		if compat.AutoSelectEnabled == nil {
			cfg.AutoSelectEnabled = true
		}
		if compat.Panel != nil && compat.PanelEnabled == nil {
			cfg.PanelEnabled = compat.Panel.Enabled
			if compat.Panel.Bind != "" {
				cfg.PanelBind = compat.Panel.Bind
			}
			if compat.Panel.Port > 0 {
				cfg.PanelPort = compat.Panel.Port
			}
			if compat.Panel.Token != "" {
				cfg.PanelToken = compat.Panel.Token
			}
		}
	}

	// token/secret 为空时 Normalize 已生成新值，必须落盘，否则每次 Load 都换一个。
	needPersist := false
	var rawSecrets struct {
		PanelToken       string `json:"panel_token"`
		ControllerSecret string `json:"controller_secret"`
	}
	if err := json.Unmarshal(raw, &rawSecrets); err == nil {
		if rawSecrets.ControllerSecret == "" {
			needPersist = true
		}
		if rawSecrets.PanelToken == "" && (compat.Panel == nil || compat.Panel.Token == "") {
			needPersist = true
		}
	}
	Normalize(cfg)
	if needPersist {
		if err := Save(cfg); err != nil {
			return cfg, err
		}
	}
	return cfg, nil
}

// WriteFileAtomic writes data to a unique temp file in the same directory,
// fsyncs it, and atomically renames it into place.
func WriteFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpPath := f.Name()
	cleanup := func() { _ = os.Remove(tmpPath) }
	if err := f.Chmod(perm); err != nil {
		_ = f.Close()
		cleanup()
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		cleanup()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		cleanup()
		return err
	}
	if err := f.Close(); err != nil {
		cleanup()
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		cleanup()
		return err
	}
	return nil
}

func Save(cfg *Config) error {
	if err := EnsureDirs(); err != nil {
		return err
	}
	Normalize(cfg)
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return WriteFileAtomic(ConfigPath(), data, 0o600)
}

func ReadModuleMeta(moduleDir string) ModuleMeta {
	meta := ModuleMeta{
		ID:      DefaultModuleID,
		Name:    DefaultModuleName,
		Version: DefaultVersion,
		Author:  DefaultAuthor,
	}
	f, err := os.Open(filepath.Join(moduleDir, "module.prop"))
	if err != nil {
		return meta
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		switch k {
		case "id":
			if v != "" {
				meta.ID = v
			}
		case "name":
			if v != "" {
				meta.Name = v
			}
		case "version":
			if v != "" {
				meta.Version = strings.TrimPrefix(v, "v")
			}
		case "author":
			if v != "" {
				meta.Author = v
			}
		}
	}
	return meta
}

func SubFilePath(id string) string {
	safe := filepath.Base(id)
	p := filepath.Join(SubsDir(), safe+".yaml")
	if _, err := os.Stat(p); err == nil {
		return p
	}
	alt := filepath.Join(SubsDir(), safe+".yml")
	if _, err := os.Stat(alt); err == nil {
		return alt
	}
	return p
}

func (c *Config) ResolveSubPath(id string) string {
	for _, s := range c.Subs {
		if s.ID == id && s.Filename != "" {
			cand := filepath.Join(SubsDir(), filepath.Base(s.Filename))
			if _, err := os.Stat(cand); err == nil {
				return cand
			}
		}
	}
	return SubFilePath(id)
}

func (c *Config) ActiveSub() *SubMeta {
	for i := range c.Subs {
		if c.Subs[i].ID == c.ActiveSubID {
			sub := c.Subs[i]
			sub.Active = true
			return &sub
		}
	}
	return nil
}
