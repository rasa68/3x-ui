package service

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net"
	"regexp"
	"strings"
	"time"

	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/logger"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

type HwidRequest struct {
	Hwid        string
	UserAgent   string
	DeviceOS    string
	OsVersion   string
	DeviceModel string
	ClientApp   string
	ClientIP    string
}

type HwidGateResult struct {
	Allowed           bool
	Blocked           bool
	Active            bool
	NotSupported      bool
	MaxDevicesReached bool
	LimitReached      bool
	Limit             int
	Registered        int
}

// HwidSlotStatus is the aggregate device-slot view exposed to subscribers:
// counters only, no hwid value or hash, no email, no device metadata.
type HwidSlotStatus struct {
	Active     bool `json:"active" example:"true"`
	Limit      int  `json:"limit" example:"2"`
	Registered int  `json:"registered" example:"1"`
	Remaining  int  `json:"remaining" example:"1"`
	Full       bool `json:"full" example:"false"`
}

const (
	minHwidLength         = 6
	hwidFingerprintLength = 12
)

var errClientHwidWriteNotSerialized = errors.New("client HWID write requires the serialized transaction")

var errHwidUnblockNoFreeSlot = errors.New("device limit reached: remove a device or raise the limit before unblocking this one")

type ClientHwidInfo struct {
	Id          int    `json:"id"`
	Blocked     bool   `json:"blocked"`
	FirstSeen   int64  `json:"firstSeen"`
	LastSeen    int64  `json:"lastSeen"`
	UserAgent   string `json:"userAgent"`
	DeviceOS    string `json:"deviceOs"`
	OsVersion   string `json:"osVersion"`
	DeviceModel string `json:"deviceModel"`
	ClientApp   string `json:"clientApp"`
	Estimated   bool   `json:"estimated"`
	Fingerprint string `json:"fingerprint"`
}

func hashHwid(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func shortHwidFingerprint(hash string) string {
	if len(hash) <= hwidFingerprintLength {
		return hash
	}
	return hash[:hwidFingerprintLength]
}

func trimHwidMeta(s string) string {
	s = strings.TrimSpace(s)
	r := []rune(s)
	if len(r) > 512 {
		return string(r[:512])
	}
	return s
}

func normalizeHwidRequest(req HwidRequest) HwidRequest {
	return HwidRequest{
		Hwid:        strings.TrimSpace(req.Hwid),
		UserAgent:   trimHwidMeta(req.UserAgent),
		DeviceOS:    trimHwidMeta(req.DeviceOS),
		OsVersion:   trimHwidMeta(req.OsVersion),
		DeviceModel: trimHwidMeta(req.DeviceModel),
		ClientApp:   trimHwidMeta(req.ClientApp),
		ClientIP:    strings.TrimSpace(req.ClientIP),
	}
}

// The subscription body is built for disabled clients too, so an expired,
// depleted or suspended client must keep holding the limit of its subId.
func effectiveHwidLimitForSubID(tx *gorm.DB, subID string) (int, error) {
	var limit int
	err := tx.Model(&model.ClientRecord{}).
		Where("sub_id = ?", subID).
		Select("COALESCE(MAX(limit_hwid), 0)").
		Scan(&limit).Error
	return limit, err
}

// subIDHasEnabledClient separates "no device limit" from "no such subscription":
// effectiveHwidLimitForSubID yields 0 for both.
func subIDHasEnabledClient(tx *gorm.DB, subID string) (bool, error) {
	var enabled int64
	err := tx.Model(&model.ClientRecord{}).
		Where("sub_id = ? AND enable = ?", subID, true).
		Count(&enabled).Error
	return enabled > 0, err
}

func (s *ClientService) EnforceHwidForSubID(subID string, req HwidRequest) (HwidGateResult, error) {
	var res HwidGateResult
	subID = strings.TrimSpace(subID)
	if subID == "" {
		res.Allowed = true
		return res, nil
	}

	db := database.GetDB()
	limit, err := effectiveHwidLimitForSubID(db, subID)
	if err != nil {
		return res, err
	}
	req = normalizeHwidRequest(req)
	// Bans are independent of the registration limit, including limit == 0.
	if len(req.Hwid) >= minHwidLength {
		var blocked int64
		if err := db.Model(&model.ClientHwid{}).
			Where("sub_id = ? AND hwid_hash = ? AND blocked = ?", subID, hashHwid(req.Hwid), true).
			Count(&blocked).Error; err != nil {
			return res, err
		}
		if blocked > 0 {
			return HwidGateResult{Active: true, Blocked: true, Limit: limit}, nil
		}
	} else if estimatedKindBlocked(db, subID, req) {
		return HwidGateResult{Active: true, Blocked: true, Limit: limit}, nil
	}
	if limit <= 0 {
		if len(req.Hwid) < minHwidLength {
			trackEstimatedHwid(db, subID, req)
			return HwidGateResult{Allowed: true}, nil
		}
		// The gate runs before the sub lookup; a subId no client owns gets no row.
		known, err := subIDHasEnabledClient(db, subID)
		if err != nil {
			return res, err
		}
		// A limit set since the read above sends the request through the gate below.
		if !known || trackUnlimitedHwid(db, subID, req) {
			return HwidGateResult{Allowed: true}, nil
		}
	}

	res.Active = true
	res.Limit = limit
	if len(req.Hwid) < minHwidLength {
		res.NotSupported = true
		trackEstimatedHwid(db, subID, req)
		return res, nil
	}
	hwidHash := hashHwid(req.Hwid)

	err = db.Transaction(func(tx *gorm.DB) error {
		limit, err := effectiveHwidLimitForSubID(tx, subID)
		if err != nil {
			return err
		}
		if limit <= 0 {
			res = HwidGateResult{Allowed: true}
			return nil
		}
		res.Active = true
		res.Limit = limit
		now := time.Now().UnixMilli()
		var existing model.ClientHwid
		err = tx.Where("sub_id = ? AND hwid_hash = ?", subID, hwidHash).First(&existing).Error
		if err == nil {
			if existing.Blocked {
				res.Blocked = true
				return nil
			}
			if err := tx.Model(&model.ClientHwid{}).Where("id = ?", existing.Id).Updates(map[string]any{
				"last_seen": now, "user_agent": req.UserAgent, "device_os": req.DeviceOS, "os_version": req.OsVersion, "device_model": req.DeviceModel, "client_app": req.ClientApp,
			}).Error; err != nil {
				return err
			}
			var count int64
			if err := tx.Model(&model.ClientHwid{}).Where("sub_id = ? AND blocked = ? AND estimated = ?", subID, false, false).Count(&count).Error; err != nil {
				return err
			}
			res.Allowed = true
			res.Registered = int(count)
			res.LimitReached = count >= int64(limit)
			return nil
		}
		if !errors.Is(err, gorm.ErrRecordNotFound) {
			return err
		}
		var count int64
		if err := tx.Model(&model.ClientHwid{}).Where("sub_id = ? AND blocked = ? AND estimated = ?", subID, false, false).Count(&count).Error; err != nil {
			return err
		}
		res.Registered = int(count)
		if count >= int64(limit) {
			res.MaxDevicesReached = true
			res.LimitReached = true
			return nil
		}
		if err := tx.Create(&model.ClientHwid{SubID: subID, HwidHash: hwidHash, FirstSeen: now, LastSeen: now, UserAgent: req.UserAgent, DeviceOS: req.DeviceOS, OsVersion: req.OsVersion, DeviceModel: req.DeviceModel, ClientApp: req.ClientApp}).Error; err != nil {
			return err
		}
		dropEstimatedTwin(tx, subID, req)
		res.Allowed = true
		res.Registered = int(count) + 1
		res.LimitReached = res.Registered >= limit
		return nil
	})
	return res, err
}

// trackUnlimitedHwid lists devices of a sub with no HWID limit in the panel. It is
// best-effort: a failed write must not deny a subscription nothing restricts.
// False means the sub has a limit by now and no row was written.
func trackUnlimitedHwid(db *gorm.DB, subID string, req HwidRequest) bool {
	limited := false
	now := time.Now().UnixMilli()
	err := db.Transaction(func(tx *gorm.DB) error {
		// A row landing behind setClientLimitHwidByEmailTx's trim would stay registered
		// above the limit, so the caller's read does not count here.
		limit, err := effectiveHwidLimitForSubID(tx, subID)
		if err != nil {
			return err
		}
		if limited = limit > 0; limited {
			return nil
		}
		return tx.Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "sub_id"}, {Name: "hwid_hash"}},
			DoUpdates: clause.AssignmentColumns([]string{"last_seen", "user_agent", "device_os", "os_version", "device_model", "client_app"}),
		}).Create(&model.ClientHwid{SubID: subID, HwidHash: hashHwid(req.Hwid), FirstSeen: now, LastSeen: now, UserAgent: req.UserAgent, DeviceOS: req.DeviceOS, OsVersion: req.OsVersion, DeviceModel: req.DeviceModel, ClientApp: req.ClientApp}).Error
	})
	if err != nil {
		logger.Warning("track HWID for unlimited subscription failed:", err)
		return !limited
	}
	if !limited {
		dropEstimatedTwin(db, subID, req)
	}
	return !limited
}

const (
	estimatedHwidPrefix    = "est:"
	estimatedHwidTTLMs     = 30 * 24 * 60 * 60 * 1000
	estimatedMigrateAfter  = 15 * 60 * 1000
	maxEstimatedPerSubID   = 20
	estimatedPruneScanMax  = 1000
	estimatedHashHalfChars = 32
)

var digitRuns = regexp.MustCompile(`[0-9]+`)

// estimatedAppName drops the trailing version token: "Happ 2.1.0" -> "Happ".
func estimatedAppName(app string) string {
	f := strings.Fields(app)
	if len(f) > 1 && len(f[len(f)-1]) > 0 && f[len(f)-1][0] >= '0' && f[len(f)-1][0] <= '9' {
		f = f[:len(f)-1]
	}
	return strings.Join(f, " ")
}

func ipPrefixForFingerprint(raw string) string {
	ip := net.ParseIP(raw)
	if ip == nil {
		return ""
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.Mask(net.CIDRMask(24, 32)).String()
	}
	return ip.Mask(net.CIDRMask(64, 128)).String()
}

// estimatedKind describes what kind of client sent a request without a HWID:
// app, model and OS when they are known, otherwise the User-Agent with its
// numbers removed (so a custom or generic UA still identifies the client and
// version bumps do not create a new device). "" means nothing to go on.
func estimatedKind(req HwidRequest) string {
	app := strings.ToLower(estimatedAppName(req.ClientApp))
	model := strings.ToLower(strings.TrimSpace(req.DeviceModel))
	osName := strings.ToLower(strings.TrimSpace(req.DeviceOS))
	if app != "" || model != "" || osName != "" {
		return strings.Join([]string{app, model, osName}, "|")
	}
	ua := strings.ToLower(strings.TrimSpace(digitRuns.ReplaceAllString(req.UserAgent, "")))
	if ua == "" {
		return ""
	}
	return "ua:" + ua
}

// estimatedHwidHash is kindHash(32 hex) + networkHash(32 hex): the first half
// groups the same kind of client, the second half tells networks apart.
func estimatedHwidHash(req HwidRequest) string {
	kind := estimatedKind(req)
	if kind == "" {
		return ""
	}
	return estimatedKindHash(kind) + hashHwid("net:" + ipPrefixForFingerprint(req.ClientIP))[:estimatedHashHalfChars]
}

func estimatedKindHash(kind string) string {
	return hashHwid(estimatedHwidPrefix + kind)[:estimatedHashHalfChars]
}

// trackEstimatedHwid lists a device that sent no HWID. Best effort and
// display-only: estimated rows are excluded from every limit count.
//
// One device that changes network (Wi-Fi <-> mobile) must not become two
// rows, so the network only separates clients that are active at the same
// time: a request from a new network takes over the row of the same kind that
// has been quiet for estimatedMigrateAfter, and only becomes a new row when
// every row of that kind was seen more recently than that.
func trackEstimatedHwid(db *gorm.DB, subID string, req HwidRequest) {
	hash := estimatedHwidHash(req)
	if hash == "" {
		return
	}
	var known int64
	if err := db.Model(&model.ClientRecord{}).Where("sub_id = ?", subID).Count(&known).Error; err != nil || known == 0 {
		return
	}
	kindHash := hash[:estimatedHashHalfChars]
	now := time.Now().UnixMilli()
	err := db.Transaction(func(tx *gorm.DB) error {
		var rows []model.ClientHwid
		if err := tx.Where("sub_id = ? AND estimated = ? AND hwid_hash LIKE ?", subID, true, kindHash+"%").
			Order("last_seen DESC").Find(&rows).Error; err != nil {
			return err
		}
		meta := map[string]any{
			"last_seen": now, "user_agent": req.UserAgent, "device_os": req.DeviceOS,
			"os_version": req.OsVersion, "device_model": req.DeviceModel, "client_app": req.ClientApp,
		}
		for _, r := range rows {
			if r.HwidHash == hash {
				return tx.Model(&model.ClientHwid{}).Where("id = ?", r.Id).Updates(meta).Error
			}
		}
		for _, r := range rows {
			if now-r.LastSeen >= estimatedMigrateAfter {
				meta["hwid_hash"] = hash
				return tx.Model(&model.ClientHwid{}).Where("id = ?", r.Id).Updates(meta).Error
			}
		}
		return tx.Create(&model.ClientHwid{SubID: subID, HwidHash: hash, FirstSeen: now, LastSeen: now, UserAgent: req.UserAgent, DeviceOS: req.DeviceOS, OsVersion: req.OsVersion, DeviceModel: req.DeviceModel, ClientApp: req.ClientApp, Estimated: true}).Error
	})
	if err != nil {
		logger.Warning("track estimated device failed:", err)
		return
	}
	pruneEstimatedHwids(db, subID, now)
}

// estimatedKindBlocked reports whether the admin blocked an estimated device of
// this request's kind (same app, model and system). An estimated device has no
// HWID, so the ban covers every no-HWID request of that kind on the subscription.
// The blocked rows are touched so the admin sees the attempts.
func estimatedKindBlocked(db *gorm.DB, subID string, req HwidRequest) bool {
	kind := estimatedKind(req)
	if kind == "" {
		return false
	}
	prefix := estimatedKindHash(kind) + "%"
	var blocked int64
	if err := db.Model(&model.ClientHwid{}).
		Where("sub_id = ? AND estimated = ? AND blocked = ? AND hwid_hash LIKE ?", subID, true, true, prefix).
		Count(&blocked).Error; err != nil || blocked == 0 {
		return false
	}
	_ = db.Model(&model.ClientHwid{}).
		Where("sub_id = ? AND estimated = ? AND blocked = ? AND hwid_hash LIKE ?", subID, true, true, prefix).
		Update("last_seen", time.Now().UnixMilli()).Error
	return true
}

// pruneEstimatedHwids drops estimated rows older than the TTL and keeps only
// the newest maxEstimatedPerSubID, so spoofed User-Agents cannot grow the table.
func pruneEstimatedHwids(db *gorm.DB, subID string, now int64) {
	if err := db.Where("sub_id = ? AND estimated = ? AND blocked = ? AND last_seen < ?", subID, true, false, now-estimatedHwidTTLMs).Delete(&model.ClientHwid{}).Error; err != nil {
		logger.Warning("prune estimated devices failed:", err)
		return
	}
	var stale []int
	err := db.Model(&model.ClientHwid{}).
		Where("sub_id = ? AND estimated = ? AND blocked = ?", subID, true, false).
		Order("last_seen DESC").
		Order("id DESC").
		Limit(estimatedPruneScanMax).
		Offset(maxEstimatedPerSubID).
		Pluck("id", &stale).Error
	if err == nil && len(stale) > 0 {
		_ = db.Where("id IN ?", stale).Delete(&model.ClientHwid{}).Error
	}
}

// dropEstimatedTwin removes the most recently seen estimated row of the same
// kind once that device registers with a real HWID, so it is not listed twice.
func dropEstimatedTwin(db *gorm.DB, subID string, req HwidRequest) {
	kind := estimatedKind(req)
	if kind == "" {
		return
	}
	var id int
	err := db.Model(&model.ClientHwid{}).
		Where("sub_id = ? AND estimated = ? AND blocked = ? AND hwid_hash LIKE ?", subID, true, false, estimatedKindHash(kind)+"%").
		Order("last_seen DESC").Limit(1).Pluck("id", &id).Error
	if err == nil && id != 0 {
		_ = db.Where("id = ?", id).Delete(&model.ClientHwid{}).Error
	}
}

// HwidLimitActiveForSubID is SELECT-only and shares the gate's limit query: true
// means EnforceHwidForSubID hands this subscription to registered devices only.
func (s *ClientService) HwidLimitActiveForSubID(subID string) (bool, error) {
	subID = strings.TrimSpace(subID)
	if subID == "" {
		return false, nil
	}
	limit, err := effectiveHwidLimitForSubID(database.GetDB(), subID)
	return limit > 0, err
}

// SubConfigAccess is which of a subscription's configs a reader without a registered
// device, such as the sub page or the Telegram bot, may be given. The zero value gives none.
type SubConfigAccess int

const (
	SubConfigsNone SubConfigAccess = iota
	SubConfigsHandImport
	SubConfigsAll
)

// ConfigAccessWithoutDevice decides that access for the page and the bot alike: a device-limited
// subscription gives none, or with subHwidManualImportOnPage the hand-imported ones; an error gives none.
func (s *ClientService) ConfigAccessWithoutDevice(subID string) (SubConfigAccess, error) {
	limited, err := s.HwidLimitActiveForSubID(subID)
	if err != nil {
		return SubConfigsNone, err
	}
	if !limited {
		return SubConfigsAll, nil
	}
	manualImport, err := (&SettingService{}).GetSubHwidManualImportOnPage()
	if err != nil {
		return SubConfigsNone, err
	}
	if manualImport {
		return SubConfigsHandImport, nil
	}
	return SubConfigsNone, nil
}

// HwidSlotStatusForSubID is SELECT-only: it must never write client_hwids or
// last_seen. It shares the gate's limit query, so limit == limit enforced.
func (s *ClientService) HwidSlotStatusForSubID(subID string) (status HwidSlotStatus, found bool, err error) {
	subID = strings.TrimSpace(subID)
	if subID == "" {
		return status, false, nil
	}

	db := database.GetDB()
	known, err := subIDHasEnabledClient(db, subID)
	if err != nil || !known {
		return status, false, err
	}

	limit, err := effectiveHwidLimitForSubID(db, subID)
	if err != nil {
		return status, false, err
	}
	if limit <= 0 {
		return status, true, nil
	}

	var registered int64
	if err := db.Model(&model.ClientHwid{}).Where("sub_id = ? AND blocked = ? AND estimated = ?", subID, false, false).Count(&registered).Error; err != nil {
		return status, false, err
	}
	status.Active = true
	status.Limit = limit
	status.Registered = int(registered)
	status.Remaining = max(limit-status.Registered, 0)
	status.Full = status.Registered >= limit
	return status, true, nil
}

func (s *ClientService) ListClientHwids(email string) ([]ClientHwidInfo, error) {
	rec, err := s.GetRecordByEmail(nil, email)
	if err != nil {
		return nil, err
	}
	subID := strings.TrimSpace(rec.SubID)
	if subID == "" {
		return nil, nil
	}
	var rows []model.ClientHwid
	if err := database.GetDB().
		Where("sub_id = ?", subID).
		Order("last_seen DESC").
		Order("id DESC").
		Find(&rows).Error; err != nil {
		return nil, err
	}
	out := make([]ClientHwidInfo, 0, len(rows))
	for _, r := range rows {
		out = append(out, ClientHwidInfo{
			Id:          r.Id,
			Blocked:     r.Blocked,
			FirstSeen:   r.FirstSeen,
			LastSeen:    r.LastSeen,
			UserAgent:   r.UserAgent,
			DeviceOS:    r.DeviceOS,
			OsVersion:   r.OsVersion,
			DeviceModel: r.DeviceModel,
			ClientApp:   r.ClientApp,
			Estimated:   r.Estimated,
			Fingerprint: shortHwidFingerprint(r.HwidHash),
		})
	}
	return out, nil
}

func (s *ClientService) ClearClientHwids(email string) error {
	rec, err := s.GetRecordByEmail(nil, email)
	if err != nil {
		return err
	}
	subID := strings.TrimSpace(rec.SubID)
	if subID == "" {
		return nil
	}
	// Clearing the registration log must not silently revoke device bans.
	return database.GetDB().Where("sub_id = ? AND blocked = ?", subID, false).Delete(&model.ClientHwid{}).Error
}

// DeleteClientHwid removes one device, scoped to the client's sub_id: ids
// are a global auto-increment, so an id outside this subscription won't match.
func (s *ClientService) DeleteClientHwid(email string, id int) error {
	rec, err := s.GetRecordByEmail(nil, email)
	if err != nil {
		return err
	}
	subID := strings.TrimSpace(rec.SubID)
	if subID == "" {
		return errors.New("client has no subscription id")
	}
	res := database.GetDB().Where("sub_id = ? AND id = ? AND blocked = ?", subID, id, false).Delete(&model.ClientHwid{})
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		return errors.New("device not found or blocked; unblock it before removing")
	}
	return nil
}

// SetClientHwidBlocked keeps the registration as a persistent ban scoped to
// this subscription. Banned devices do not consume registration slots.
func (s *ClientService) SetClientHwidBlocked(email string, id int, blocked bool) error {
	return runSerializedTx(func(tx *gorm.DB) error {
		var rec model.ClientRecord
		if err := tx.Where("email = ?", email).First(&rec).Error; err != nil {
			return err
		}
		subID := strings.TrimSpace(rec.SubID)
		if subID == "" {
			return errors.New("client has no subscription id")
		}
		var row model.ClientHwid
		if err := tx.Where("sub_id = ? AND id = ?", subID, id).First(&row).Error; err != nil {
			return errors.New("device not found")
		}
		// Estimated devices never held a registration slot.
		if !blocked && !row.Estimated {
			if err := requireFreeHwidSlotToUnblock(tx, subID, id); err != nil {
				return err
			}
		}
		res := tx.Model(&model.ClientHwid{}).
			Where("sub_id = ? AND id = ?", subID, id).
			Update("blocked", blocked)
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected == 0 {
			return errors.New("device not found")
		}
		return nil
	})
}

// A banned device holds no slot, so lifting its ban needs one: registered devices
// must never exceed the limit, and nothing trims after an unblock.
func requireFreeHwidSlotToUnblock(tx *gorm.DB, subID string, id int) error {
	limit, err := effectiveHwidLimitForSubID(tx, subID)
	if err != nil || limit <= 0 {
		return err
	}
	var banned int64
	if err := tx.Model(&model.ClientHwid{}).Where("sub_id = ? AND id = ? AND blocked = ?", subID, id, true).Count(&banned).Error; err != nil {
		return err
	}
	if banned == 0 {
		return nil
	}
	var registered int64
	if err := tx.Model(&model.ClientHwid{}).Where("sub_id = ? AND blocked = ? AND estimated = ?", subID, false, false).Count(&registered).Error; err != nil {
		return err
	}
	if registered >= int64(limit) {
		return errHwidUnblockNoFreeSlot
	}
	return nil
}

// SetClientHwidLimitByEmail sets the device limit of a client (0 = unlimited) and
// trims the registered devices when the limit is lowered.
func (s *ClientService) SetClientHwidLimitByEmail(email string, limit int) error {
	return s.setClientLimitHwidByEmail(email, limit)
}

// Serialize the limit write and trim with SyncInbound and client deletion.
func (s *ClientService) setClientLimitHwidByEmail(email string, limit int) error {
	return runSerializedTx(func(tx *gorm.DB) error {
		return s.setClientLimitHwidByEmailTx(tx, email, limit)
	})
}

func (s *ClientService) setClientLimitHwidByEmailTx(tx *gorm.DB, email string, limit int) error {
	if !isSerializedTx(tx) {
		return errClientHwidWriteNotSerialized
	}
	if limit < 0 {
		limit = 0
	}
	var rec model.ClientRecord
	if err := tx.Where("email = ?", email).First(&rec).Error; err != nil {
		return err
	}
	if err := tx.Model(&model.ClientRecord{}).Where("id = ?", rec.Id).UpdateColumn("limit_hwid", limit).Error; err != nil {
		return err
	}
	subID := strings.TrimSpace(rec.SubID)
	if subID == "" {
		return nil
	}
	effective, err := effectiveHwidLimitForSubID(tx, subID)
	if err != nil {
		return err
	}
	return trimClientHwidsForSubID(tx, subID, effective)
}

func trimClientHwidsForSubID(tx *gorm.DB, subID string, limit int) error {
	subID = strings.TrimSpace(subID)
	if subID == "" || limit <= 0 {
		return nil
	}
	var keep []int
	if err := tx.Model(&model.ClientHwid{}).
		Where("sub_id = ? AND blocked = ? AND estimated = ?", subID, false, false).
		Order("last_seen DESC").
		Order("id DESC").
		Limit(limit).
		Pluck("id", &keep).Error; err != nil {
		return err
	}
	if len(keep) == 0 {
		return tx.Where("sub_id = ? AND blocked = ? AND estimated = ?", subID, false, false).Delete(&model.ClientHwid{}).Error
	}
	return tx.Where("sub_id = ? AND blocked = ? AND estimated = ? AND id NOT IN ?", subID, false, false, keep).Delete(&model.ClientHwid{}).Error
}

func clearClientHwidsBySubIDTx(tx *gorm.DB, subIDs ...string) error {
	if !isSerializedTx(tx) {
		return errClientHwidWriteNotSerialized
	}
	clean := make([]string, 0, len(subIDs))
	seen := map[string]struct{}{}
	for _, subID := range subIDs {
		subID = strings.TrimSpace(subID)
		if subID == "" {
			continue
		}
		if _, ok := seen[subID]; ok {
			continue
		}
		seen[subID] = struct{}{}
		clean = append(clean, subID)
	}
	for _, batch := range chunkStrings(clean, sqlInChunk) {
		if err := tx.Where("sub_id IN ?", batch).Delete(&model.ClientHwid{}).Error; err != nil {
			return err
		}
	}
	return nil
}
