package exporters

import (
	"context"
	"time"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/operator/admission/rules"
)

type Exporter interface {
	SendAdmissionAlert(ctx context.Context, ruleFailure rules.RuleFailure)
	SendRegistryStatus(ctx context.Context, guid string, status armotypes.RegistryScanStatus, statusMessage string, time time.Time)
}
