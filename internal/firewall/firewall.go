package firewall

import (
	"context"
	"net/netip"
	"time"

	"linuxhoneypot/internal/model"
)

type Service interface {
	Name() string
	Setup(context.Context) error
	Block(context.Context, netip.Addr, *time.Time) error
	Unblock(context.Context, netip.Addr) error
	Reconcile(context.Context, []model.BlockRecord) error
}
