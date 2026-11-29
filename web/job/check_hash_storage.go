package job

import (
	"github.com/mhsanaei/3x-ui/v2/web/service"
)

// CheckHashStorageJob periodically cleans up expired hash entries from the Telegram bot's hash storage.
type CheckHashStorageJob struct {
	tgbotService service.Tgbot
}

// NewCheckHashStorageJob creates a new hash storage cleanup job instance.
func NewCheckHashStorageJob() *CheckHashStorageJob {
	return new(CheckHashStorageJob)
}

// Run removes expired hash entries from the Telegram bot's hash storage.
func (j *CheckHashStorageJob) Run() {
	// The hash storage is a package global assigned only when the bot
	// actually starts; this job is registered from the bot *setting*, so
	// after a failed start it would nil-deref every run.
	if hs := j.tgbotService.GetHashStorage(); hs != nil {
		hs.RemoveExpiredHashes()
	}
}
