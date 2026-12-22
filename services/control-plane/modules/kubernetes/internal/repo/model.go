// Package repo implements PostgreSQL persistence for Kubernetes deployments.
package repo

import (
	"encoding/json"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/modules/kubernetes/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

// K8sDeploymentModel is the GORM PO for cp.k8s_deployments.
type K8sDeploymentModel struct {
	ID                string          `gorm:"column:id;type:uuid;primaryKey"`
	WorkspaceID       string          `gorm:"column:workspace_id;type:uuid;not null;uniqueIndex:ux_k8s_dep_ws_urn"`
	URN               string          `gorm:"column:urn;not null;uniqueIndex:ux_k8s_dep_ws_urn"`
	Cluster           string          `gorm:"column:cluster;not null"`
	Namespace         string          `gorm:"column:namespace;not null"`
	Name              string          `gorm:"column:name;not null"`
	Image             string          `gorm:"column:image;not null"`
	Replicas          int32           `gorm:"column:replicas;not null"`
	AvailableReplicas int32           `gorm:"column:available_replicas;not null"`
	Revision          int64           `gorm:"column:revision;not null"`
	Status            string          `gorm:"column:status;not null"`
	LabelsJSON        json.RawMessage `gorm:"column:labels;type:jsonb;not null"`
	HistoryJSON       json.RawMessage `gorm:"column:rollout_history;type:jsonb;not null"`
	PodsJSON          json.RawMessage `gorm:"column:pods;type:jsonb;not null"`
	Version           int64           `gorm:"column:version;not null"`
	UpdatedAt         time.Time       `gorm:"column:updated_at;not null"`
}

func (K8sDeploymentModel) TableName() string { return "cp.k8s_deployments" }

func (m K8sDeploymentModel) ToDomain() (domain.Deployment, error) {
	var labels map[string]string
	if len(m.LabelsJSON) > 0 {
		if err := json.Unmarshal(m.LabelsJSON, &labels); err != nil {
			return domain.Deployment{}, err
		}
	}
	var history []domain.RolloutRevision
	if len(m.HistoryJSON) > 0 {
		if err := json.Unmarshal(m.HistoryJSON, &history); err != nil {
			return domain.Deployment{}, err
		}
	}
	var pods []domain.PodSummary
	if len(m.PodsJSON) > 0 {
		if err := json.Unmarshal(m.PodsJSON, &pods); err != nil {
			return domain.Deployment{}, err
		}
	}
	return domain.NewDeployment(
		m.ID,
		contracts.WorkspaceID(m.WorkspaceID),
		m.URN,
		m.Cluster,
		m.Namespace,
		m.Name,
		m.Image,
		m.Replicas,
		m.AvailableReplicas,
		m.Revision,
		domain.DeploymentStatus(m.Status),
		labels,
		history,
		pods,
		m.Version,
		m.UpdatedAt,
	)
}

func FromDomain(d domain.Deployment) (K8sDeploymentModel, error) {
	labelsRaw := json.RawMessage(`{}`)
	if len(d.Labels) > 0 {
		b, err := json.Marshal(d.Labels)
		if err != nil {
			return K8sDeploymentModel{}, err
		}
		labelsRaw = b
	}
	historyRaw := json.RawMessage(`[]`)
	if len(d.RolloutHistory) > 0 {
		b, err := json.Marshal(d.RolloutHistory)
		if err != nil {
			return K8sDeploymentModel{}, err
		}
		historyRaw = b
	}
	podsRaw := json.RawMessage(`[]`)
	if len(d.Pods) > 0 {
		b, err := json.Marshal(d.Pods)
		if err != nil {
			return K8sDeploymentModel{}, err
		}
		podsRaw = b
	}
	return K8sDeploymentModel{
		ID:                d.ID,
		WorkspaceID:       d.WorkspaceID.String(),
		URN:               d.URN,
		Cluster:           d.Cluster,
		Namespace:         d.Namespace,
		Name:              d.Name,
		Image:             d.Image,
		Replicas:          d.Replicas,
		AvailableReplicas: d.AvailableReplicas,
		Revision:          d.Revision,
		Status:            string(d.Status),
		LabelsJSON:        labelsRaw,
		HistoryJSON:       historyRaw,
		PodsJSON:          podsRaw,
		Version:           d.Version,
		UpdatedAt:         d.UpdatedAt.UTC(),
	}, nil
}
