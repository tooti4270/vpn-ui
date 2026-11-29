package job

import (
	"sort"
	"time"

	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/web/service"
)

// SidecarLimitJob is the fix-section-2 enforcement worker for the
// inbounds the Xray core does not serve. Only the sing-box family
// exposes an account-attributed live connection view (its Clash API,
// see web/service/sidecar_limits.go); TrustTunnel and Mieru provably
// do not (live-probe evidence in web/service/trusttunnel.go and
// web/service/mieru.go), so their IP limits are documented unenforced
// rather than faked here.
//
// Every 10s — the traffic tick's cadence — it runs one IP-limit pass
// over the sing-box connections (over-limit ones closed), folds the
// observed account addresses into the panel's client-IP telemetry
// (the same InboundClientIps rows the Xray access-log scrape
// maintains, so the client info modal shows sidecar devices too), and
// reconciles the per-inbound tc shaping that carries the sidecar
// speed limits for all three families.
type SidecarLimitJob struct {
	singboxService service.SingboxService
	inboundService service.InboundService
	ipLog          *CheckClientIpJob
}

// NewSidecarLimitJob creates the sidecar limit enforcement worker.
func NewSidecarLimitJob() *SidecarLimitJob {
	return &SidecarLimitJob{ipLog: NewCheckClientIpJob()}
}

func (j *SidecarLimitJob) Run() {
	observed := map[string][]string{}
	if obs, err := j.singboxService.EnforceSingboxIPLimits(); err != nil {
		logger.Warning("sidecar ip limit: sing-box pass failed:", err)
	} else {
		mergeObserved(observed, obs)
	}
	j.recordObserved(observed)
	service.SyncSidecarShaping(&j.inboundService)
}

// mergeObserved unions src's addresses into dst, per account.
func mergeObserved(dst, src map[string][]string) {
	for email, ips := range src {
		seen := map[string]bool{}
		for _, ip := range dst[email] {
			seen[ip] = true
		}
		for _, ip := range ips {
			if !seen[ip] {
				dst[email] = append(dst[email], ip)
				seen[ip] = true
			}
		}
	}
}

// recordObserved writes the pass's observations through the same
// get/add/update path (and the same 30-minute staleness merge) the
// access-log scrape uses, so both writers produce one consistent
// per-account address list.
func (j *SidecarLimitJob) recordObserved(observed map[string][]string) {
	if len(observed) == 0 {
		return
	}
	now := time.Now().Unix()
	emails := make([]string, 0, len(observed))
	for email := range observed {
		emails = append(emails, email)
	}
	sort.Strings(emails)
	for _, email := range emails {
		ips := observed[email]
		if len(ips) == 0 {
			continue
		}
		stamped := make([]IPWithTimestamp, 0, len(ips))
		for _, ip := range ips {
			stamped = append(stamped, IPWithTimestamp{IP: ip, Timestamp: now})
		}
		record, err := j.ipLog.getInboundClientIps(email)
		if err != nil {
			_ = j.ipLog.addInboundClientIps(email, stamped)
			continue
		}
		j.ipLog.updateInboundClientIps(record, email, stamped)
	}
}
