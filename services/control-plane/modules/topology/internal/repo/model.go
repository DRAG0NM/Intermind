// Package repo implements PostgreSQL persistence for topology with atomic Outbox writes.
package repo

import (
	"encoding/json"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/kernel"
	"github.com/DRAG0NM/Intermind/services/control-plane/modules/topology/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

type TopologyNodeModel struct {
	ID             string          `gorm:"column:id;type:uuid;primaryKey"`
	WorkspaceID    string          `gorm:"column:workspace_id;type:uuid;not null;uniqueIndex:ux_topo_node_ws_urn"`
	URN            string          `gorm:"column:urn;not null;uniqueIndex:ux_topo_node_ws_urn"`
	EntityKind     string          `gorm:"column:entity_kind;not null"`
	Name           string          `gorm:"column:name;not null"`
	ClusterID      string          `gorm:"column:cluster_id;not null;default:'default'"`
	Region         string          `gorm:"column:region;not null;default:'us-east-1'"`
	Version        int64           `gorm:"column:version;not null"`
	LabelsJSON     json.RawMessage `gorm:"column:labels;type:jsonb;not null"`
	PropertiesJSON json.RawMessage `gorm:"column:properties;type:jsonb;not null"`
	ObservedAt     time.Time       `gorm:"column:observed_at;not null"`
}

func (TopologyNodeModel) TableName() string { return "cp.topology_nodes" }

func (m TopologyNodeModel) ToDomain() (domain.TopologyNode, error) {
	var labels map[string]string
	if len(m.LabelsJSON) > 0 {
		if err := json.Unmarshal(m.LabelsJSON, &labels); err != nil {
			return domain.TopologyNode{}, err
		}
	}
	var props map[string]any
	if len(m.PropertiesJSON) > 0 {
		if err := json.Unmarshal(m.PropertiesJSON, &props); err != nil {
			return domain.TopologyNode{}, err
		}
	}
	node, err := domain.NewTopologyNode(m.ID, contracts.WorkspaceID(m.WorkspaceID), m.URN, m.EntityKind, m.Name, m.Version, labels, props, m.ObservedAt)
	if err != nil {
		return domain.TopologyNode{}, err
	}
	return node.WithCluster(m.ClusterID, m.Region), nil
}

func NodeFromDomain(n domain.TopologyNode) (TopologyNodeModel, error) {
	labelsRaw := json.RawMessage(`{}`)
	if len(n.Labels) > 0 {
		b, err := json.Marshal(n.Labels)
		if err != nil {
			return TopologyNodeModel{}, err
		}
		labelsRaw = b
	}
	propsRaw := json.RawMessage(`{}`)
	if len(n.Properties) > 0 {
		b, err := json.Marshal(n.Properties)
		if err != nil {
			return TopologyNodeModel{}, err
		}
		propsRaw = b
	}
	cid, reg := domain.NormalizeCluster(n.ClusterID, n.Region)
	return TopologyNodeModel{
		ID:             n.ID,
		WorkspaceID:    n.WorkspaceID.String(),
		URN:            n.URN,
		EntityKind:     n.EntityKind,
		Name:           n.Name,
		ClusterID:      cid,
		Region:         reg,
		Version:        n.Version,
		LabelsJSON:     labelsRaw,
		PropertiesJSON: propsRaw,
		ObservedAt:     n.ObservedAt.UTC(),
	}, nil
}

type TopologyEdgeModel struct {
	ID           string    `gorm:"column:id;type:uuid;primaryKey"`
	WorkspaceID  string    `gorm:"column:workspace_id;type:uuid;not null"`
	SourceURN    string    `gorm:"column:source_urn;not null"`
	RelationType string    `gorm:"column:relation_type;not null"`
	TargetURN    string    `gorm:"column:target_urn;not null"`
	ObservedAt   time.Time `gorm:"column:observed_at;not null"`
}

func (TopologyEdgeModel) TableName() string { return "cp.topology_edges" }

func (m TopologyEdgeModel) ToDomain() (domain.TopologyEdge, error) {
	ws := contracts.WorkspaceID(m.WorkspaceID)
	return domain.NewTopologyEdge(m.ID, ws, ws, m.SourceURN, m.RelationType, ws, m.TargetURN, m.ObservedAt)
}

func EdgeFromDomain(e domain.TopologyEdge) TopologyEdgeModel {
	return TopologyEdgeModel{
		ID:           e.ID,
		WorkspaceID:  e.WorkspaceID.String(),
		SourceURN:    e.SourceURN,
		RelationType: e.RelationType,
		TargetURN:    e.TargetURN,
		ObservedAt:   e.ObservedAt.UTC(),
	}
}

type OutboxEventModel struct {
	ID           string          `gorm:"column:id;type:uuid;primaryKey"`
	WorkspaceID  string          `gorm:"column:workspace_id;type:uuid;not null"`
	EventType    string          `gorm:"column:event_type;not null"`
	Subject      string          `gorm:"column:subject;not null"`
	AggregateURN string          `gorm:"column:aggregate_urn;not null"`
	Payload      json.RawMessage `gorm:"column:payload;type:jsonb;not null"`
	CreatedAt    time.Time       `gorm:"column:created_at;primaryKey"`
}

func (OutboxEventModel) TableName() string { return "cp.outbox_events" }

func OutboxFromRecord(rec kernel.OutboxRecord) OutboxEventModel {
	return OutboxEventModel{
		ID:           rec.ID,
		WorkspaceID:  rec.WorkspaceID.String(),
		EventType:    rec.EventType,
		Subject:      rec.Subject,
		AggregateURN: rec.AggregateURN,
		Payload:      rec.Payload,
		CreatedAt:    rec.CreatedAt.UTC(),
	}
}
