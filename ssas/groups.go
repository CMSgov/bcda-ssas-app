package ssas

import (
	"context"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strconv"
	"time"

	"github.com/CMSgov/bcda-ssas-app/ssas/constants"
	"gorm.io/gorm"
)

type Group struct {
	gorm.Model
	GroupID string    `gorm:"unique;not null" json:"group_id"`
	XData   string    `gorm:"type:text" json:"xdata"`
	Data    GroupData `gorm:"type:jsonb" json:"data"`
	Systems []System  `gorm:"foreignkey:GID"`
}

type SystemSummary struct {
	ID         uint      `json:"id"`
	GID        uint      `json:"-"`
	ClientName string    `json:"client_name"`
	ClientID   string    `json:"client_id"`
	IPs        []string  `json:"ips,omitempty" gorm:"-"`
	UpdatedAt  time.Time `json:"updated_at"`
	SGAKey     string    `json:"sga_key"`
}

func (SystemSummary) TableName() string {
	return "systems"
}

type GroupSummary struct {
	ID        uint            `json:"id"`
	GroupID   string          `json:"group_id"`
	XData     string          `json:"xdata"`
	CreatedAt time.Time       `json:"created_at"`
	Systems   []SystemSummary `json:"systems" gorm:"foreignkey:GID;association_foreignkey:ID"`
}

func (GroupSummary) TableName() string {
	return "groups"
}

type GroupList struct {
	Count      int            `json:"count"`
	ReportedAt time.Time      `json:"reported_at"`
	Groups     []GroupSummary `json:"groups"`
}

type GroupData struct {
	GroupID   string     `json:"group_id"`
	Name      string     `json:"name"`
	XData     string     `json:"xdata"`
	Users     []string   `json:"users,omitempty"`
	Scopes    []string   `json:"scopes,omitempty"`
	Systems   []System   `gorm:"-" json:"systems,omitempty"`
	Resources []Resource `json:"resources,omitempty"`
}

type XData struct {
	CMSIDs []string `json:"cms_ids"`
}

func parseCMSID(xData string) (string, error) {
	var parsed XData
	if err := json.Unmarshal([]byte(xData), &parsed); err != nil {
		return "", fmt.Errorf("could not get CMS_ID from xdata: %s; unable to parse xdata: %w", xData, err)
	}
	if len(parsed.CMSIDs) != 1 {
		return "", fmt.Errorf("could not get CMS_ID from xdata: %s; number of CMS_IDs not equal to 1", xData)
	}
	return parsed.CMSIDs[0], nil
}

// Value implements the driver.Value interface for GroupData.
func (gd GroupData) Value() (driver.Value, error) {
	// TODO: pull from configurable setting for db timeout
	timeoutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	systems, _ := GetSystemsByGroupIDString(timeoutCtx, gd.GroupID)

	gd.Systems = systems

	return json.Marshal(gd)
}

// Make the GroupData struct implement the sql.Scanner interface
func (gd *GroupData) Scan(value interface{}) error {
	b, ok := value.([]byte)
	if !ok {
		return errors.New("type assertion to []byte failed")
	}

	if err := json.Unmarshal(b, &gd); err != nil {
		return err
	}

	timeoutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	systems, _ := GetSystemsByGroupIDString(timeoutCtx, gd.GroupID)
	gd.Systems = systems

	return nil
}

type Resource struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// Example: ["bcda-api"]
	Scopes []string `json:"scopes"`
}

type GroupRepository interface {
	CreateGroup(ctx context.Context, gd GroupData) (Group, error)
	DeleteGroup(ctx context.Context, id string) error
	GetGroupByGroupID(ctx context.Context, groupID string) (Group, error)
	GetGroupByID(ctx context.Context, id string) (Group, error)
	ListGroups(ctx context.Context) (list GroupList, err error)
	UpdateGroup(ctx context.Context, id string, gd GroupData) (Group, error)
	XDataFor(ctx context.Context, system System) (string, error)
	cascadeDeleteGroup(ctx context.Context, group Group) error
}

type GormGroupRepository struct {
	db *gorm.DB
}

func NewGroupRepository(db *gorm.DB) *GormGroupRepository {
	return &GormGroupRepository{db: db}
}

var PATTERNS_4I = []string{
	"^C\\d{4}$",    // Kidney Care Choices (KCC) Model - Comprehensive Kidney Care Contracting
	"^K\\d{4}$",    // Kidney Care Choices (KCC) Model - Kidney Care First
	"^D\\d{4}$",    // ACO REACH Model, formerly Global and Professional Direct Contracting Model (GPDC) Model
	"^IOTA\\d{3}$", // Increasing Organ Transplant Access (IOTA) Model
	"^L\\d{4}$",    // Long Term Enhanced ACO Design (LEAD) Model
}
var PATTERNS_ACOMS = []string{
	"^A\\d{4}$", // Medicare Shared Savings Program
}
var PATTERNS_IHP = []string{
	"^DA\\d{4}$",                   // CMS Data Aggregation Contract
	"^GUIDE-\\d{4}$",               // GUIDE (Guiding an Improved Dementia Experience) Model
	"^ACCES\\d{5}$",                // ACCESS (Advancing Chronic Care with Effective, Scalable Solutions) Model
	"^(H[A-Z]{2}[SHPG]|MD)\\d{4}$", // States Achieving Healthcare Efficiency through Accountable Design (AHEAD) Model
}

func patternsForSGA(sgaKey string) []string {
	switch sgaKey {
	case "4i":
		return PATTERNS_4I
	case "aco-ms":
		return PATTERNS_ACOMS
	case "ihp":
		return PATTERNS_IHP
	default:
		return []string{}
	}
}

func validCMSIDForSGA(sgaKey string, cmsID string) bool {
	sgaPatterns := patternsForSGA(sgaKey)
	for _, p := range sgaPatterns {
		rgx := regexp.MustCompile(p)
		if rgx.MatchString(cmsID) {
			return true
		}
	}
	return false
}

func (g *GormGroupRepository) CreateGroup(ctx context.Context, gd GroupData) (Group, error) {
	if gd.GroupID == "" {
		err := fmt.Errorf("group_id cannot be blank")
		return Group{}, err
	}

	xd := gd.XData
	if xd != "" {
		if s, err := strconv.Unquote(xd); err == nil {
			xd = s
		}
	}

	skipSGAAuthCheck := fmt.Sprintf("%v", ctx.Value(constants.CtxSGASkipAuthKey))
	if skipSGAAuthCheck != "true" {
		requesterSGAKey, ok := ctx.Value(constants.CtxSGAKey).(string)
		if !ok || requesterSGAKey == "" {
			return Group{}, fmt.Errorf("missing SGA key in context")
		}
		cmsID, err := parseCMSID(xd)
		if err != nil {
			return Group{}, err
		}
		if !validCMSIDForSGA(requesterSGAKey, cmsID) {
			return Group{}, fmt.Errorf("error authorizing requesting system (%+v) to group with xdata %s", requesterSGAKey, gd.XData)
		}
	}

	group := Group{
		GroupID: gd.GroupID,
		XData:   xd,
		Data:    gd,
	}
	err := g.db.WithContext(ctx).Save(&group).Error
	if err != nil {
		return Group{}, err
	}

	return group, nil
}

func (g *GormGroupRepository) ListGroups(ctx context.Context) (list GroupList, err error) {
	groups := []GroupSummary{}
	err = g.db.WithContext(ctx).Table("groups").Where("deleted_at IS NULL").Preload("Systems").Find(&groups).Error
	if err != nil {
		return GroupList{}, err
	}

	list.Count = len(groups)
	list.ReportedAt = time.Now()

	skipSGAAuthCheck := fmt.Sprintf("%v", ctx.Value(constants.CtxSGASkipAuthKey))
	if skipSGAAuthCheck != "true" {
		requesterSGAKey := fmt.Sprintf("%v", ctx.Value(constants.CtxSGAKey))

		groups = slices.DeleteFunc(groups, func(group GroupSummary) bool {
			// remove all unauthorized systems
			group.Systems = slices.DeleteFunc(group.Systems, func(system SystemSummary) bool {
				return system.SGAKey != requesterSGAKey
			})

			// remove group if no authorized systems
			return len(group.Systems) == 0
		})
	}

	list.Groups = groups

	return list, nil
}

func (g *GormGroupRepository) UpdateGroup(ctx context.Context, id string, gd GroupData) (Group, error) {
	group, err := g.GetGroupByID(ctx, id)
	if err != nil {
		return Group{}, err
	}

	xd := gd.XData
	if xd != "" {
		if s, err := strconv.Unquote(xd); err == nil {
			xd = s
		}
	}

	skipSGAAuthCheck := fmt.Sprintf("%v", ctx.Value(constants.CtxSGASkipAuthKey))
	if skipSGAAuthCheck != "true" {
		requesterSGAKey, ok := ctx.Value(constants.CtxSGAKey).(string)
		if !ok || requesterSGAKey == "" {
			return Group{}, fmt.Errorf("missing SGA key in context")
		}
		cmsID, err := parseCMSID(xd)
		if err != nil {
			return Group{}, err
		}
		if !validCMSIDForSGA(requesterSGAKey, cmsID) {
			return Group{}, fmt.Errorf("error authorizing requesting system (%+v) to group with xdata %s", requesterSGAKey, gd.XData)
		}
	}

	gd.GroupID = group.Data.GroupID
	gd.Name = group.Data.Name
	group.Data = gd
	err = g.db.WithContext(ctx).Save(&group).Error
	if err != nil {
		return Group{}, err
	}

	return group, nil
}

func (g *GormGroupRepository) DeleteGroup(ctx context.Context, id string) error {
	group, err := g.GetGroupByID(ctx, id)
	if err != nil {
		return err
	}

	err = g.cascadeDeleteGroup(ctx, group)
	if err != nil {
		return err
	}

	return nil
}

func (g *GormGroupRepository) cascadeDeleteGroup(ctx context.Context, group Group) error {
	var (
		system        System
		encryptionKey EncryptionKey
		secret        Secret
		systemIds     []int
	)

	tx := g.db.WithContext(ctx).Begin()
	defer func() {
		if r := recover(); r != nil {
			tx.Rollback()
		}
	}()

	tx.Table("systems").Where("group_id = ?", group.GroupID).Pluck("id", &systemIds)
	tx.Where("system_id IN (?)", systemIds).Delete(&encryptionKey)
	tx.Where("system_id IN (?)", systemIds).Delete(&secret)
	tx.Where("id IN (?)", systemIds).Delete(&system)
	tx.Delete(&group)

	err := tx.Commit().Error
	if err != nil {
		return err
	}

	return nil
}

func (g *GormGroupRepository) GetGroupByGroupID(ctx context.Context, groupID string) (group Group, err error) {
	err = g.db.WithContext(ctx).First(&group, "group_id = ?", groupID).Error
	if err != nil {
		return Group{}, err
	}

	return group, nil
}

// GetGroupByID returns the group associated with the provided ID
func (g *GormGroupRepository) GetGroupByID(ctx context.Context, id string) (group Group, err error) {
	id1, err := strconv.ParseUint(id, 10, 64)
	if err != nil {
		return Group{}, err
	}

	err = g.db.WithContext(ctx).First(&group, id1).Error
	if err != nil {
		return Group{}, err
	}

	skipSGAAuthCheck := fmt.Sprintf("%v", ctx.Value(constants.CtxSGASkipAuthKey))
	if skipSGAAuthCheck != "true" {
		sgaKeyFromGroupID, err := GetSGAKeyByGroupID(ctx, g.db, group.GroupID)
		requesterSGAKey := fmt.Sprintf("%v", ctx.Value(constants.CtxSGAKey))

		if err != nil || sgaKeyFromGroupID != requesterSGAKey {
			return Group{}, fmt.Errorf("error authorizing requesting system (%+v) to group with groupID: %v: %+v", requesterSGAKey, group.GroupID, err)
		}
	}

	return group, nil
}

// DataForSystem returns the group extra data associated with this system
func (g *GormGroupRepository) XDataFor(ctx context.Context, system System) (string, error) {
	if system.GID > math.MaxInt {
		return "", fmt.Errorf("group id %v uint overflow converting to int", system.GID)
	}
	group, err := g.GetGroupByID(ctx, strconv.Itoa(int(system.GID)))
	if err != nil {
		return "", err
	}
	return group.XData, nil
}

func GetACOIDFromSystem(ctx context.Context, system System, gr GroupRepository) (string, error) {
	xdata, err := gr.XDataFor(ctx, system)
	if err != nil {
		return "", err
	}

	if xdata == "" {
		return "", fmt.Errorf("group XData is empty")
	}

	// Unquote if quoted
	if u, err := strconv.Unquote(xdata); err == nil {
		xdata = u
	}

	return parseCMSID(xdata)
}
