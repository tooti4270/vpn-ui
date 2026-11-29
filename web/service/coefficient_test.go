package service

import (
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

// TestBillDeltaCoefficientOnly pins the flat fold: delta x coefficient,
// apportioned across directions with the exact scaled total.
func TestBillDeltaCoefficientOnly(t *testing.T) {
	inb := &model.Inbound{Coefficient: 2}
	up, down := billDelta(inb, 0, 10*mb, 30*mb)
	if up != 20*mb || down != 60*mb {
		t.Errorf("billDelta coef=2 (10,30)MB = (%d,%d); want (20,60)MB", up, down)
	}
	half := &model.Inbound{Coefficient: 0.5}
	up, down = billDelta(half, 0, 0, 101)
	if up+down != 51 { // round(101*0.5)=51 (banker's? math.Round(50.5)=51)
		t.Errorf("billDelta coef=0.5 down=101 total = %d; want 51", up+down)
	}
}

// TestBillDeltaCoefficientOneIsIdentity is the regression pin: coefficient
// 1 (and the legacy 0) must be byte-identical to the old accounting,
// including when a threshold multiplier is also configured.
func TestBillDeltaCoefficientOneIsIdentity(t *testing.T) {
	for _, coef := range []float64{1, 0} {
		inb := policy(gb, 2)
		inb.Coefficient = coef
		gotUp, gotDown := billDelta(inb, gb-4*mb, 5*mb, 5*mb)
		wantUp, wantDown := multiplyDelta(policy(gb, 2), gb-4*mb, 5*mb, 5*mb)
		if gotUp != wantUp || gotDown != wantDown {
			t.Errorf("coef=%v: billDelta = (%d,%d); want multiplyDelta (%d,%d)", coef, gotUp, gotDown, wantUp, wantDown)
		}
	}
}

// TestBillDeltaCompositionCoefficientFirst pins the composition rule:
// the coefficient scales the raw delta FIRST, and the threshold
// multiplier then evaluates on the scaled figure. Canonical case: the
// raw delta alone would stay below the threshold, the scaled delta
// crosses it, so the part of the SCALED delta past the threshold is
// weighted. current=0, threshold=100, coef=2, mult=3, raw=60:
// scaled=120; 100 at 1x + 20 at 3x = 160.
func TestBillDeltaCompositionCoefficientFirst(t *testing.T) {
	inb := policy(100, 3)
	inb.Coefficient = 2
	up, down := billDelta(inb, 0, 0, 60)
	if up != 0 || down != 160 {
		t.Errorf("billDelta composition = (%d,%d); want (0,160)", up, down)
	}
	// And the mirror: raw past threshold but scaled (coef<1) below it
	// bills at 1x on the scaled figure only.
	inb2 := policy(100, 3)
	inb2.Coefficient = 0.5
	up, down = billDelta(inb2, 0, 0, 120) // scaled 60 < 100
	if up+down != 60 {
		t.Errorf("billDelta coef<1 composition total = %d; want 60", up+down)
	}
}

// TestApplyCoefficientInvalidIsRaw: poisoned coefficients bill raw.
func TestApplyCoefficientInvalidIsRaw(t *testing.T) {
	for _, c := range []float64{-1, 101, 0.001} {
		up, down := applyCoefficient(&model.Inbound{Coefficient: c}, 100, 100)
		if up != 100 || down != 100 {
			t.Errorf("coef=%v: got (%d,%d); want raw (100,100)", c, up, down)
		}
	}
}

// TestAddClientTrafficCoefficientFold is the local-path fold at the
// addClientTraffic level (the same entry the node reconcile path feeds,
// with the source inbound stamped): delta x coefficient is billed,
// all_time stays raw.
func TestAddClientTrafficCoefficientFold(t *testing.T) {
	id, email := seedAccountingDB(t, &xray.ClientTraffic{Email: "coef@test", Enable: true})
	if err := database.GetDB().Model(&model.Inbound{}).Where("id = ?", id).
		Update("coefficient", 2).Error; err != nil {
		t.Fatalf("set coefficient: %v", err)
	}
	s := &InboundService{}
	err := s.addClientTraffic(database.GetDB(), []*xray.ClientTraffic{
		{Email: email, InboundId: id, Up: 100, Down: 1000},
	})
	if err != nil {
		t.Fatalf("addClientTraffic: %v", err)
	}
	got := readTraffic(t, email)
	if got.Up != 200 || got.Down != 2000 {
		t.Errorf("up/down = %d/%d; want 200/2000 (delta x coefficient 2)", got.Up, got.Down)
	}
	if got.AllTime != 1100 {
		t.Errorf("all_time = %d; want 1100 (raw)", got.AllTime)
	}
}
