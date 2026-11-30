package job

import (
	"time"

	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/web/service"
)

// ResellerCutoffJob is the reseller lifecycle worker (phase 1.4): on every
// tick it cuts off resellers who expired or spent their balance with live
// accounts, and restores the ones an admin has since topped up or extended.
// All of the logic — and all of the state — lives in
// ResellerService.EvaluateCutoffs; this is only the clock on it.
//
// One minute, in line with the panel's other state-enforcement ticks (the
// traffic job's own sweep runs every 10s, the RADIUS session cleanup every
// 60s): a cutoff is not a hot path, and a minute bounds how long a spent
// reseller's accounts can keep serving after the balance hits zero.
type ResellerCutoffJob struct {
	resellerService service.ResellerService
}

// NewResellerCutoffJob creates a new reseller cutoff job instance.
func NewResellerCutoffJob() *ResellerCutoffJob {
	return &ResellerCutoffJob{}
}

// Run evaluates every reseller once. Errors are logged, never fatal: a
// failed tick is retried by the next one.
func (j *ResellerCutoffJob) Run() {
	if err := j.resellerService.EvaluateCutoffs(time.Now()); err != nil {
		logger.Warning("reseller cutoff job: ", err)
	}
}
