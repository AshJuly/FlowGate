package netrules

import (
	"reflect"
	"testing"

	"flowgate/internal/config"
)

func TestParseParcelOutputs(t *testing.T) {
	// Single-line void OK
	if !ParseParcelVoidOK("Result: Parcel(\t00000000    '....')") {
		t.Fatal("expected single-line void OK parcel to pass")
	}
	// Exception reply (e.g. SecurityException / non-zero status)
	errParcel := "Result: Parcel(\t\n0x00000000: ffffffff 00000038 006e004f 0079006c '....8...O.n.l.y.')\n"
	if ParseParcelVoidOK(errParcel) {
		t.Fatal("expected non-zero status parcel to fail ParseParcelVoidOK")
	}
	if _, ok := ParseParcelInt32Array(errParcel); ok {
		t.Fatal("expected error parcel to fail ParseParcelInt32Array")
	}

	// Empty int[]
	empty, ok := ParseParcelInt32Array("Result: Parcel(\t00000000 00000000   '........')")
	if !ok || len(empty) != 0 {
		t.Fatalf("expected empty int[] ok=true, got %v ok=%v", empty, ok)
	}

	// Single-line int[] with 1 UID (10144 = 0x27a0)
	one, ok := ParseParcelInt32Array("Result: Parcel(\t00000000 00000001 000027a0  '.........'..')")
	if !ok || !reflect.DeepEqual(one, []int{10144}) {
		t.Fatalf("expected [10144], got %v ok=%v", one, ok)
	}

	// Multi-line int[] with 4 UIDs (10144, 10145, 10167, 99910167)
	multi := "Result: Parcel(\n" +
		"  0x00000000: 00000000 00000004 000027a0 000027a1 '..........'..'..'\n" +
		"  0x00000010: 000027b7 05f48217                   '.'......')\n"
	got, ok := ParseParcelInt32Array(multi)
	want := []int{10144, 10145, 10167, 99910167}
	if !ok || !reflect.DeepEqual(got, want) {
		t.Fatalf("expected %v, got %v ok=%v", want, got, ok)
	}
}

func TestClearColorOSNetBlocksOnlyClearsTargetedUIDs(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Enabled = true
	cfg.SelectedPackages = []string{"com.google.android.youtube", "org.telegram.messenger"}

	var clearedUIDs []int
	ops := colorosNetControlOps{
		Available: func() bool { return true },
		ResolvePackages: func(pkgs []string) ([]int, map[string][]int) {
			return []int{10144, 10145, 10167, 10334, 99910167}, nil
		},
		GetUidsWithPolicy: func(policy int) ([]int, bool) {
			switch policy {
			case 1:
				return []int{10389, 10999}, true // 10389=YouTube (selected), 10999=unrelated user-blocked app
			case 4:
				return []int{10144, 10145, 10167, 99910167, 10888}, true // Google core + unrelated 10888
			default:
				return nil, true
			}
		},
		SetUidPolicy: func(uid, policy int) error {
			if policy != 0 {
				t.Fatalf("expected policy=0, got %d", policy)
			}
			clearedUIDs = append(clearedUIDs, uid)
			return nil
		},
	}

	n := clearColorOSNetBlocksWith(cfg, []int{10389, 10399}, ops)
	want := []int{10144, 10145, 10167, 10389, 99910167}
	if n != len(want) || !reflect.DeepEqual(clearedUIDs, want) {
		t.Fatalf("expected cleared=%v (n=%d), got %v (n=%d)", want, len(want), clearedUIDs, n)
	}
}

func TestClearColorOSNetBlocksSkipsNonColorOSAndBeforeBootCompleted(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Enabled = true
	cfg.SelectedPackages = []string{"com.android.vending"}

	// Non-ColorOS: Available() == false -> zero calls
	getCalls := 0
	ops := colorosNetControlOps{
		Available: func() bool { return false },
		GetUidsWithPolicy: func(int) ([]int, bool) {
			getCalls++
			return nil, false
		},
	}
	if n := clearColorOSNetBlocksWith(cfg, []int{10145}, ops); n != 0 || getCalls != 0 {
		t.Fatalf("expected no-op on non-ColorOS, n=%d getCalls=%d", n, getCalls)
	}

	// Boot gate: ClearOEMNetBlocks must refuse before boot_completed=1
	origBoot := config.IsBootCompletedFunc
	origSys := config.SystemServerPIDFunc
	defer func() {
		config.IsBootCompletedFunc = origBoot
		config.SystemServerPIDFunc = origSys
	}()
	config.IsBootCompletedFunc = func() bool { return false }
	config.SystemServerPIDFunc = func() int { return 1000 }
	if n := ClearOEMNetBlocks(cfg, []int{10145}); n != 0 {
		t.Fatalf("expected 0 before boot_completed, got %d", n)
	}
}
