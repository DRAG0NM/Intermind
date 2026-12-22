// Package repo implements PostgreSQL persistence for database diagnostic instances.
package repo

import (
	"encoding/json"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/modules/database/internal/domain"
	"github.com/DRAG0NM/Intermind/services/control-plane/pkg/contracts"
)

// DBInstanceModel is the GORM PO for cp.db_instances.
type DBInstanceModel struct {
	ID              string          `gorm:"column:id;type:uuid;primaryKey"`
	WorkspaceID     string          `gorm:"column:workspace_id;type:uuid;not null;uniqueIndex:ux_db_inst_ws_urn"`
	URN             string          `gorm:"column:urn;not null;uniqueIndex:ux_db_inst_ws_urn"`
	Name            string          `gorm:"column:name;not null"`
	Engine          string          `gorm:"column:engine;not null"`
	Host            string          `gorm:"column:host;not null"`
	Port            int             `gorm:"column:port;not null"`
	DatabaseName    string          `gorm:"column:database_name;not null"`
	CredentialRef   string          `gorm:"column:credential_ref;not null"`
	PoolMaxConns    int             `gorm:"column:pool_max_conns;not null"`
	PoolActiveConns int             `gorm:"column:pool_active_conns;not null"`
	PoolIdleConns   int             `gorm:"column:pool_idle_conns;not null"`
	Status          string          `gorm:"column:status;not null"`
	MetadataJSON    json.RawMessage `gorm:"column:metadata;type:jsonb;not null"`
	Version         int64           `gorm:"column:version;not null"`
	UpdatedAt       time.Time       `gorm:"column:updated_at;not null"`
}

func (DBInstanceModel) TableName() string { return "cp.db_instances" }

func (m DBInstanceModel) ToDomain() (domain.DBInstance, error) {
	var meta map[string]string
	if len(m.MetadataJSON) > 0 {
		if err := json.Unmarshal(m.MetadataJSON, &meta); err != nil {
			return domain.DBInstance{}, err
		}
	}
	return domain.NewDBInstance(
		m.ID,
		contracts.WorkspaceID(m.WorkspaceID),
		m.URN,
		m.Name,
		domain.Engine(m.Engine),
		m.Host,
		m.Port,
		m.DatabaseName,
		m.CredentialRef,
		m.PoolMaxConns,
		m.PoolActiveConns,
		m.PoolIdleConns,
		domain.InstanceStatus(m.Status),
		meta,
		m.Version,
		m.UpdatedAt,
	)
}

func FromDomain(d domain.DBInstance) (DBInstanceModel, error) {
	metaRaw := json.RawMessage(`{}`)
	if len(d.Metadata) > 0 {
		b, err := json.Marshal(d.Metadata)
		if err != nil {
			return DBInstanceModel{}, err
		}
		metaRaw = b
	}
	return DBInstanceModel{
		ID:              d.ID,
		WorkspaceID:     d.WorkspaceID.String(),
		URN:             d.URN,
		Name:            d.Name,
		Engine:          string(d.Engine),
		Host:            d.Host,
		Port:            d.Port,
		DatabaseName:    d.DatabaseName,
		CredentialRef:   d.CredentialRef,
		PoolMaxConns:    d.PoolMaxConns,
		PoolActiveConns: d.PoolActiveConns,
		PoolIdleConns:   d.PoolIdleConns,
		Status:          string(d.Status),
		MetadataJSON:    metaRaw,
		Version:         d.Version,
		UpdatedAt:       d.UpdatedAt.UTC(),
	}, nil
}
