package api

import (
	"encoding/json"
	"testing"
	"time"

	"flowgate/internal/config"
)

func TestV280FavoriteRouteTestAndSubAutoUpdate(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("ASHFLOW_DATA_DIR", tmp)

	cfg := config.DefaultConfig()
	cfg.Enabled = true
	cfg.AppRoutingMode = "selected"
	cfg.SelectedPackages = []string{"com.google.android.youtube"}
	cfg.DomainProxyEnabled = true
	cfg.DomainRules = []string{"github.com"}
	cfg.DirectDomainRules = []string{"cn.example.com"}
	cfg.RejectDomainRules = []string{"ads.example.com"}
	if err := config.Save(cfg); err != nil {
		t.Fatal(err)
	}

	// 1. node_favorite toggle on and off
	res, err := Dispatch("node_favorite", []byte(`{"node":"JP-Node-01"}`))
	if err != nil {
		t.Fatalf("node_favorite add failed: %v", err)
	}
	m := res.(map[string]any)
	if favs, ok := m["favorite_nodes"].([]string); !ok || len(favs) != 1 || favs[0] != "JP-Node-01" {
		t.Fatalf("unexpected favorites after add: %+v", m)
	}
	res2, err := Dispatch("node_favorite", []byte(`{"node":"JP-Node-01"}`))
	if err != nil {
		t.Fatalf("node_favorite remove failed: %v", err)
	}
	if favs := res2.(map[string]any)["favorite_nodes"].([]string); len(favs) != 0 {
		t.Fatalf("expected empty favorites after toggle off, got %v", favs)
	}

	// 2. route_test for domain + app
	rtRaw, err := Dispatch("route_test", []byte(`{"domain":"api.github.com","pkg":"com.google.android.youtube"}`))
	if err != nil {
		t.Fatalf("route_test failed: %v", err)
	}
	b, _ := json.Marshal(rtRaw)
	var rt struct {
		Domain struct {
			Action string `json:"action"`
		} `json:"domain"`
		App struct {
			Action string `json:"action"`
		} `json:"app"`
	}
	if err := json.Unmarshal(b, &rt); err != nil {
		t.Fatal(err)
	}
	if rt.Domain.Action != "direct" || rt.App.Action != "proxy" {
		t.Fatalf("unexpected route_test result: %s", string(b))
	}

	// 2b. route_test unified query (by display name & configured package)
	qtRaw, err := Dispatch("route_test", []byte(`{"query":"YouTube"}`))
	if err != nil {
		t.Fatalf("route_test query=YouTube failed: %v", err)
	}
	qb, _ := json.Marshal(qtRaw)
	if string(qb) == "" || !json.Valid(qb) {
		t.Fatalf("invalid query response: %s", string(qb))
	}
	var qt struct {
		App struct {
			Package string `json:"package"`
			Action  string `json:"action"`
		} `json:"app"`
	}
	_ = json.Unmarshal(qb, &qt)
	if qt.App.Package != "com.google.android.youtube" || qt.App.Action != "proxy" {
		t.Fatalf("expected unified query YouTube -> com.google.android.youtube proxy, got %s", string(qb))
	}

	// 3. config_set sub auto update interval & disable
	if _, err := Dispatch("config_set", []byte(`{"sub_auto_update_hours":12,"sub_auto_update_disabled":false}`)); err != nil {
		t.Fatalf("config_set 12h failed: %v", err)
	}
	loaded, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	if loaded.EffectiveSubAutoUpdateInterval() != 12*time.Hour {
		t.Fatalf("expected 12h interval, got %v", loaded.EffectiveSubAutoUpdateInterval())
	}

	if _, err := Dispatch("config_set", []byte(`{"sub_auto_update_disabled":true}`)); err != nil {
		t.Fatalf("config_set disable failed: %v", err)
	}
	loaded, _ = config.Load()
	if loaded.EffectiveSubAutoUpdateInterval() != 0 {
		t.Fatalf("expected 0 when disabled, got %v", loaded.EffectiveSubAutoUpdateInterval())
	}
}
