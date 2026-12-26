package job

import (
	"context"
	"time"

	"github.com/mhsanaei/3x-ui/v3/internal/web/service"
)

type NftForwardJob struct {
	nftService service.NftForwardService
}

func NewNftForwardJob() *NftForwardJob {
	return &NftForwardJob{}
}

func (j *NftForwardJob) Run() {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	j.nftService.RunScheduledMaintenance(ctx, time.Now())
}
