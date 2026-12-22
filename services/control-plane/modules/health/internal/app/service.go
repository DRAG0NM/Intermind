// Package app implements health module use cases and defines repository ports.
package app

import (
	"context"
	"fmt"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/modules/health/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

// DefaultWorkspaceID is used for process-level liveness checks not scoped to a tenant.
const DefaultWorkspaceID contracts.WorkspaceID = "00000000-0000-0000-0000-000000000000"

// ProbeRepository defines persistence ports using BatchGet to prevent N+1 queries.
type ProbeRepository interface {
	Ping(ctx context.Context, ws contracts.WorkspaceID) (domain.Probe, error)
	BatchGet(ctx context.Context, ws contracts.WorkspaceID, ids []string) ([]domain.Probe, error)
}

// Service coordinates health probes and capability discovery use cases.
type Service struct {
	repo     ProbeRepository
	dbPinger func(context.Context) error
}

// NewService creates a health application Service.
func NewService(repo ProbeRepository) *Service {
	return &Service{repo: repo}
}

// WithDBPinger configures a live database ping hook (e.g. *pgxpool.Pool.Ping)
// used when no GORM ProbeRepository is attached.
func (s *Service) WithDBPinger(ping func(context.Context) error) *Service {
	s.dbPinger = ping
	return s
}

// Ping executes a liveness probe for the given workspace (or DefaultWorkspaceID if empty).
func (s *Service) Ping(ctx context.Context, ws contracts.WorkspaceID) (domain.Probe, error) {
	if ws == "" {
		ws = DefaultWorkspaceID
	}
	if err := ws.Validate(); err != nil {
		return domain.Probe{}, err
	}
	if s.repo == nil {
		if s.dbPinger != nil {
			start := time.Now()
			if err := s.dbPinger(ctx); err != nil {
				return domain.Probe{}, fmt.Errorf("health postgres ping failed: %w", err)
			}
			return domain.NewProbe("pg-ping", ws, "postgres", domain.ProbeHealthy, time.Since(start).Milliseconds(), time.Now().UTC())
		}
		return domain.NewProbe("ping-self", ws, "control-plane", domain.ProbeHealthy, 0, time.Now().UTC())
	}
	probe, err := s.repo.Ping(ctx, ws)
	if err != nil {
		return domain.Probe{}, fmt.Errorf("health ping failed: %w", err)
	}
	return probe, nil
}

// BatchGetProbes retrieves multiple health probes in a single batched query.
func (s *Service) BatchGetProbes(ctx context.Context, ws contracts.WorkspaceID, ids []string) ([]domain.Probe, error) {
	if err := ws.Validate(); err != nil {
		return nil, err
	}
	if len(ids) == 0 {
		return []domain.Probe{}, nil
	}
	if s.repo == nil {
		return []domain.Probe{}, nil
	}
	return s.repo.BatchGet(ctx, ws, ids)
}
