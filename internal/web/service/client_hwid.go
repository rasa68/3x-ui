package service

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/logger"
	"github.com/mhsanaei/3x-ui/v3/internal/util/clientip"

	"gorm.io/gorm"
)

type HwidRequest struct {
	Hwid           string
	UserAgent      string
	DeviceOS       string
	OsVersion      string
	DeviceModel    string
	ClientApp      string
	ClientIP       string
	AcceptLang     string
	SubFormat      string
	TlsFingerprint string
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
	Id                int      `json:"id"`
	Blocked           bool     `json:"blocked"`
	FirstSeen         int64    `json:"firstSeen"`
	LastSeen          int64    `json:"lastSeen"`
	UserAgent         string   `json:"userAgent"`
	DeviceOS          string   `json:"deviceOs"`
	OsVersion         string   `json:"osVersion"`
	DeviceModel       string   `json:"deviceModel"`
	ClientApp         string   `json:"clientApp"`
	LastNetPrefix     string   `json:"lastNetPrefix,omitempty"`
	AcceptLang        string   `json:"acceptLang,omitempty"`
	SubFormat         string   `json:"subFormat,omitempty"`
	TlsFingerprint    string   `json:"tlsFingerprint,omitempty"`
	Confidence        string   `json:"confidence,omitempty"`
	SeenCount         int      `json:"seenCount,omitempty"`
	NetChanges        int      `json:"netChanges,omitempty"`
	ActiveOnNetwork   bool     `json:"activeOnNetwork,omitempty"`
	LiveNetCount      int      `json:"liveNetCount,omitempty"`
	UnmatchedLiveNets []string `json:"unmatchedLiveNets,omitempty"`
	Estimated         bool     `json:"estimated"`
	Fingerprint       string   `json:"fingerprint"`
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

// shortEstimatedFingerprint includes both the kind half and the start of the
// network/variant half so distinct estimated rows of the same app never render
// with an identical fingerprint label.
func shortEstimatedFingerprint(hash string) string {
	if len(hash) >= estimatedHashHalfChars+6 {
		return hash[:8] + "-" + hash[estimatedHashHalfChars:estimatedHashHalfChars+6]
	}
	return shortHwidFingerprint(hash)
}

func trimHwidMeta(s string) string {
	s = strings.TrimSpace(s)
	r := []rune(s)
	if len(r) > 512 {
		return string(r[:512])
	}
	return s
}

func trimHwidShort(s string, maxLen int) string {
	s = strings.TrimSpace(s)
	r := []rune(s)
	if len(r) > maxLen {
		return string(r[:maxLen])
	}
	return s
}

func normalizeHwidRequest(req HwidRequest) HwidRequest {
	return HwidRequest{
		Hwid:           strings.TrimSpace(req.Hwid),
		UserAgent:      trimHwidMeta(req.UserAgent),
		DeviceOS:       trimHwidMeta(req.DeviceOS),
		OsVersion:      trimHwidMeta(req.OsVersion),
		DeviceModel:    trimHwidMeta(req.DeviceModel),
		ClientApp:      trimHwidMeta(req.ClientApp),
		ClientIP:       strings.TrimSpace(req.ClientIP),
		AcceptLang:     strings.ToLower(strings.ReplaceAll(trimHwidShort(req.AcceptLang, 32), "_", "-")),
		SubFormat:      strings.ToLower(trimHwidShort(req.SubFormat, 32)),
		TlsFingerprint: strings.ToLower(trimHwidShort(req.TlsFingerprint, 64)),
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
			netPrefix := ipPrefixLabel(req.ClientIP)
			updates := buildRealHwidUpdates(existing, req, netPrefix, now)
			if err := tx.Model(&model.ClientHwid{}).Where("id = ?", existing.Id).Updates(updates).Error; err != nil {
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
		if err := tx.Create(&model.ClientHwid{
			SubID:          subID,
			HwidHash:       hwidHash,
			FirstSeen:      now,
			LastSeen:       now,
			UserAgent:      req.UserAgent,
			DeviceOS:       req.DeviceOS,
			OsVersion:      req.OsVersion,
			DeviceModel:    req.DeviceModel,
			ClientApp:      req.ClientApp,
			LastNetPrefix:  ipPrefixLabel(req.ClientIP),
			AcceptLang:     req.AcceptLang,
			SubFormat:      req.SubFormat,
			TlsFingerprint: req.TlsFingerprint,
			SeenCount:      1,
		}).Error; err != nil {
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

func buildRealHwidUpdates(existing model.ClientHwid, req HwidRequest, netPrefix string, now int64) map[string]any {
	seen := max(existing.SeenCount, 1) + 1
	netChanges := existing.NetChanges
	existingIsCF := clientip.IsCloudflarePrefix(existing.LastNetPrefix)
	newIsCF := clientip.IsCloudflarePrefix(netPrefix)
	if netPrefix != "" && existing.LastNetPrefix != "" && existing.LastNetPrefix != netPrefix && !existingIsCF && !newIsCF {
		netChanges++
	}
	updates := map[string]any{
		"last_seen":    now,
		"user_agent":   req.UserAgent,
		"device_os":    req.DeviceOS,
		"os_version":   req.OsVersion,
		"device_model": req.DeviceModel,
		"client_app":   req.ClientApp,
		"seen_count":   seen,
		"net_changes":  netChanges,
	}
	if netPrefix != "" {
		updates["last_net_prefix"] = netPrefix
	}
	if req.AcceptLang != "" {
		updates["accept_lang"] = req.AcceptLang
	}
	if req.SubFormat != "" {
		updates["sub_format"] = req.SubFormat
	}
	if req.TlsFingerprint != "" {
		updates["tls_fp"] = req.TlsFingerprint
	} else if existingIsCF && existing.TlsFingerprint != "" {
		// Drop a stale Cloudflare-edge TLS fingerprint once the request arrives cleanly.
		updates["tls_fp"] = ""
	}
	return updates
}

// trackUnlimitedHwid lists devices of a sub with no HWID limit in the panel. It is
// best-effort: a failed write must not deny a subscription nothing restricts.
// False means the sub has a limit by now and no row was written.
func trackUnlimitedHwid(db *gorm.DB, subID string, req HwidRequest) bool {
	limited := false
	now := time.Now().UnixMilli()
	hwidHash := hashHwid(req.Hwid)
	netPrefix := ipPrefixLabel(req.ClientIP)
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
		var existing model.ClientHwid
		err = tx.Where("sub_id = ? AND hwid_hash = ?", subID, hwidHash).First(&existing).Error
		if err == nil {
			updates := buildRealHwidUpdates(existing, req, netPrefix, now)
			return tx.Model(&model.ClientHwid{}).Where("id = ?", existing.Id).Updates(updates).Error
		}
		if !errors.Is(err, gorm.ErrRecordNotFound) {
			return err
		}
		return tx.Create(&model.ClientHwid{
			SubID:          subID,
			HwidHash:       hwidHash,
			FirstSeen:      now,
			LastSeen:       now,
			UserAgent:      req.UserAgent,
			DeviceOS:       req.DeviceOS,
			OsVersion:      req.OsVersion,
			DeviceModel:    req.DeviceModel,
			ClientApp:      req.ClientApp,
			LastNetPrefix:  netPrefix,
			AcceptLang:     req.AcceptLang,
			SubFormat:      req.SubFormat,
			TlsFingerprint: req.TlsFingerprint,
			SeenCount:      1,
		}).Error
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
	estimatedHwidPrefix     = "est:"
	estimatedHwidTTLMs      = 30 * 24 * 60 * 60 * 1000
	estimatedMigrateAfter   = 15 * 60 * 1000
	estimatedStalePreferMs  = 6 * 60 * 60 * 1000
	estimatedMatchThreshold = 5
	maxEstimatedPerSubID    = 20
	estimatedPruneScanMax   = 1000
	estimatedHashHalfChars  = 32
)

var (
	uaBuildRe   = regexp.MustCompile(`(?i)\bbuild/[a-z0-9._\-]+`)
	uaVersionRe = regexp.MustCompile(`(?i)(?:/|\s+)v?\d+(?:\.\d+)*(?:-[a-z0-9.]+)?(\s|$|[;),])`)
	uaSpaceRe   = regexp.MustCompile(`\s+`)
)

// estimatedAppName drops the trailing version token: "Happ 2.1.0" -> "Happ",
// "v2rayNG v1.9.0" -> "v2rayNG".
func estimatedAppName(app string) string {
	f := strings.Fields(app)
	if len(f) > 1 {
		last := f[len(f)-1]
		if len(last) > 0 && last[0] >= '0' && last[0] <= '9' {
			f = f[:len(f)-1]
		} else if len(last) > 1 && (last[0] == 'v' || last[0] == 'V') && last[1] >= '0' && last[1] <= '9' {
			f = f[:len(f)-1]
		}
	}
	return strings.Join(f, " ")
}

func majorOsVersion(ver string) string {
	ver = strings.TrimSpace(ver)
	if ver == "" || ver == "10/11" {
		return ver
	}
	if idx := strings.IndexAny(ver, "._- "); idx >= 0 {
		ver = ver[:idx]
	}
	if ver != "" && ver[0] >= '0' && ver[0] <= '9' {
		return ver
	}
	return ""
}

func primaryLangTag(lang string) string {
	lang = strings.ToLower(strings.TrimSpace(lang))
	if before, _, ok := strings.Cut(lang, "-"); ok {
		return before
	}
	return lang
}

// normalizeUaSignature strips build IDs and version tokens while preserving
// hardware model identifiers (e.g., SM-S928B, iPhone15,2, 2312DRA50G).
func normalizeUaSignature(ua string) string {
	ua = strings.ToLower(strings.TrimSpace(ua))
	if ua == "" {
		return ""
	}
	ua = uaBuildRe.ReplaceAllString(ua, "build/")
	for {
		next := uaVersionRe.ReplaceAllString(ua, "$1")
		if next == ua {
			break
		}
		ua = next
	}
	ua = uaSpaceRe.ReplaceAllString(ua, " ")
	return strings.TrimSpace(ua)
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

func ipPrefixLabel(raw string) string {
	ip := net.ParseIP(strings.TrimSpace(raw))
	if ip == nil {
		return ""
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.Mask(net.CIDRMask(24, 32)).String() + "/24"
	}
	return ip.Mask(net.CIDRMask(64, 128)).String() + "/64"
}

func estimatedBaseKind(req HwidRequest) string {
	app := strings.ToLower(estimatedAppName(req.ClientApp))
	model := strings.ToLower(strings.TrimSpace(req.DeviceModel))
	osName := strings.ToLower(strings.TrimSpace(req.DeviceOS))
	if app == "" && model == "" && osName == "" {
		return ""
	}
	return strings.Join([]string{app, model, osName}, "|")
}

// estimatedKind describes what kind of client sent a request without a HWID:
// app, model, OS and major OS version when known (omitting osMajor when blank
// so legacy fingerprints remain compatible), otherwise the normalized User-Agent
// signature preserving device model tokens. "" means nothing to go on.
func estimatedKind(req HwidRequest) string {
	if base := estimatedBaseKind(req); base != "" {
		if osMaj := strings.ToLower(majorOsVersion(req.OsVersion)); osMaj != "" {
			return base + "|" + osMaj
		}
		return base
	}
	ua := normalizeUaSignature(req.UserAgent)
	if ua == "" {
		return ""
	}
	return "ua:" + ua
}

// estimatedVariantKey adds passive request signals (language, sub format, TLS
// fingerprint, and UA signature for generic app-less clients) to separate
// distinct devices sharing the same kind and /24 CGNAT prefix.
func estimatedVariantKey(req HwidRequest) string {
	var parts []string
	if req.AcceptLang != "" {
		parts = append(parts, "l:"+strings.ToLower(req.AcceptLang))
	}
	if req.SubFormat != "" {
		parts = append(parts, "f:"+strings.ToLower(req.SubFormat))
	}
	if req.TlsFingerprint != "" {
		parts = append(parts, "t:"+strings.ToLower(req.TlsFingerprint))
	}
	if estimatedAppName(req.ClientApp) == "" && estimatedBaseKind(req) != "" {
		if ua := normalizeUaSignature(req.UserAgent); ua != "" {
			parts = append(parts, "u:"+ua)
		}
	}
	return strings.Join(parts, "|")
}

// estimatedHwidHash is kindHash(32 hex) + variantNetworkHash(32 hex): the first
// half groups the same kind of client, the second half separates networks and
// passive fingerprints (falling back to "net:<prefix>" when no extra signal is present).
func estimatedHwidHash(req HwidRequest) string {
	kind := estimatedKind(req)
	if kind == "" {
		return ""
	}
	netKey := "net:" + ipPrefixForFingerprint(req.ClientIP)
	if variant := estimatedVariantKey(req); variant != "" {
		netKey += "|" + variant
	}
	return estimatedKindHash(kind) + hashHwid(netKey)[:estimatedHashHalfChars]
}

func estimatedKindHash(kind string) string {
	return hashHwid(estimatedHwidPrefix + kind)[:estimatedHashHalfChars]
}

func isGenericDeviceModel(m string) bool {
	switch strings.ToLower(strings.TrimSpace(m)) {
	case "", "iphone", "ipad", "ipod touch", "mac", "windows pc", "linux pc":
		return true
	}
	return false
}

func computeEstimatedConfidence(req HwidRequest, netPrefix string) string {
	score := 0
	if strings.TrimSpace(req.DeviceModel) != "" {
		if isGenericDeviceModel(req.DeviceModel) {
			score++
		} else {
			score += 2
		}
	}
	if strings.TrimSpace(req.ClientApp) != "" {
		score += 2
	}
	if strings.TrimSpace(req.DeviceOS) != "" {
		if strings.TrimSpace(req.OsVersion) != "" {
			score += 2
		} else {
			score++
		}
	}
	if req.TlsFingerprint != "" {
		score += 2
	}
	if req.AcceptLang != "" {
		score++
	}
	if req.SubFormat != "" {
		score++
	}
	if netPrefix != "" {
		score++
	}
	switch {
	case score >= 7:
		return "high"
	case score >= 4:
		return "medium"
	default:
		return "low"
	}
}

func reqFromHwidRow(r model.ClientHwid) HwidRequest {
	return HwidRequest{
		UserAgent:      r.UserAgent,
		DeviceOS:       r.DeviceOS,
		OsVersion:      r.OsVersion,
		DeviceModel:    r.DeviceModel,
		ClientApp:      r.ClientApp,
		AcceptLang:     r.AcceptLang,
		SubFormat:      r.SubFormat,
		TlsFingerprint: r.TlsFingerprint,
	}
}

// scoreEstimatedMatch evaluates whether an incoming no-HWID request belongs to
// an existing unblocked estimated row. Returns -1 on any hard signal conflict or
// concurrent activity from a different network.
func scoreEstimatedMatch(row model.ClientHwid, req HwidRequest, hash, netPrefix string, now int64) int {
	rApp := strings.ToLower(estimatedAppName(row.ClientApp))
	nApp := strings.ToLower(estimatedAppName(req.ClientApp))
	if rApp != "" && nApp != "" && rApp != nApp {
		return -1
	}
	rOS := strings.ToLower(strings.TrimSpace(row.DeviceOS))
	nOS := strings.ToLower(strings.TrimSpace(req.DeviceOS))
	if rOS != "" && nOS != "" && rOS != nOS {
		return -1
	}
	rMaj := strings.ToLower(majorOsVersion(row.OsVersion))
	nMaj := strings.ToLower(majorOsVersion(req.OsVersion))
	if rMaj != "" && nMaj != "" && rMaj != nMaj {
		return -1
	}
	rModel := strings.ToLower(strings.TrimSpace(row.DeviceModel))
	nModel := strings.ToLower(strings.TrimSpace(req.DeviceModel))
	if rModel != "" && nModel != "" && rModel != nModel {
		return -1
	}
	if row.SubFormat != "" && req.SubFormat != "" && !strings.EqualFold(row.SubFormat, req.SubFormat) {
		return -1
	}
	rowIsCF := clientip.IsCloudflarePrefix(row.LastNetPrefix)
	netIsCF := clientip.IsCloudflarePrefix(netPrefix)
	if !rowIsCF && row.TlsFingerprint != "" && req.TlsFingerprint != "" && !strings.EqualFold(row.TlsFingerprint, req.TlsFingerprint) {
		return -1
	}
	rLang := primaryLangTag(row.AcceptLang)
	nLang := primaryLangTag(req.AcceptLang)
	if rLang != "" && nLang != "" && rLang != nLang {
		return -1
	}
	if rApp == "" || nApp == "" {
		rUA := normalizeUaSignature(row.UserAgent)
		nUA := normalizeUaSignature(req.UserAgent)
		if rUA != "" && nUA != "" && rUA != nUA {
			return -1
		}
	}

	// Keep concurrent requests from different /24 or /64 networks separated,
	// unless either side is a rotating Cloudflare CDN edge prefix.
	rowNetDiffers := (row.LastNetPrefix != "" && netPrefix != "" && row.LastNetPrefix != netPrefix) ||
		(row.LastNetPrefix == "" && netPrefix != "" && row.HwidHash != hash)
	if rowNetDiffers && !rowIsCF && !netIsCF && now-row.LastSeen < estimatedMigrateAfter {
		return -1
	}

	rowReq := reqFromHwidRow(row)
	kindHash := estimatedKindHash(estimatedKind(req))
	base := estimatedBaseKind(req)
	rowBase := estimatedBaseKind(rowReq)
	sameKind := strings.HasPrefix(row.HwidHash, kindHash)
	legacyBaseMatch := base != "" && base == rowBase && (row.OsVersion == "" || req.OsVersion == "")
	if !sameKind && !legacyBaseMatch {
		return -1
	}

	score := 5
	if row.TlsFingerprint != "" && req.TlsFingerprint != "" && strings.EqualFold(row.TlsFingerprint, req.TlsFingerprint) {
		score += 4
	}
	if row.AcceptLang != "" && req.AcceptLang != "" {
		if strings.EqualFold(row.AcceptLang, req.AcceptLang) {
			score += 2
		} else {
			score++
		}
	}
	if row.SubFormat != "" && req.SubFormat != "" && strings.EqualFold(row.SubFormat, req.SubFormat) {
		score += 2
	}
	if row.LastNetPrefix != "" && netPrefix != "" && row.LastNetPrefix == netPrefix {
		score += 3
	}
	if now-row.LastSeen >= estimatedMigrateAfter {
		score++
	}
	if now-row.LastSeen >= estimatedStalePreferMs {
		score++
	}
	return score
}

func buildEstimatedMeta(existing *model.ClientHwid, req HwidRequest, netPrefix, hash string, now int64) map[string]any {
	seen := 1
	netChanges := 0
	effectiveReq := req
	existingIsCF := existing != nil && clientip.IsCloudflarePrefix(existing.LastNetPrefix)
	newIsCF := clientip.IsCloudflarePrefix(netPrefix)
	clearStaleTlsFP := false
	if existing != nil {
		seen = max(existing.SeenCount, 1) + 1
		netChanges = existing.NetChanges
		if netPrefix != "" && existing.LastNetPrefix != "" && existing.LastNetPrefix != netPrefix && !existingIsCF && !newIsCF {
			netChanges++
		}
		if effectiveReq.AcceptLang == "" {
			effectiveReq.AcceptLang = existing.AcceptLang
		}
		if effectiveReq.SubFormat == "" {
			effectiveReq.SubFormat = existing.SubFormat
		}
		if effectiveReq.TlsFingerprint == "" {
			if existingIsCF {
				clearStaleTlsFP = existing.TlsFingerprint != ""
			} else {
				effectiveReq.TlsFingerprint = existing.TlsFingerprint
			}
		}
		if effectiveReq.OsVersion == "" {
			effectiveReq.OsVersion = existing.OsVersion
		}
	}
	effectiveNet := netPrefix
	if effectiveNet == "" && existing != nil {
		effectiveNet = existing.LastNetPrefix
	}
	meta := map[string]any{
		"last_seen":    now,
		"user_agent":   req.UserAgent,
		"device_os":    req.DeviceOS,
		"os_version":   effectiveReq.OsVersion,
		"device_model": req.DeviceModel,
		"client_app":   req.ClientApp,
		"seen_count":   seen,
		"net_changes":  netChanges,
		"confidence":   computeEstimatedConfidence(effectiveReq, effectiveNet),
	}
	if effectiveNet != "" {
		meta["last_net_prefix"] = effectiveNet
	}
	if effectiveReq.AcceptLang != "" {
		meta["accept_lang"] = effectiveReq.AcceptLang
	}
	if effectiveReq.SubFormat != "" {
		meta["sub_format"] = effectiveReq.SubFormat
	}
	if effectiveReq.TlsFingerprint != "" {
		meta["tls_fp"] = effectiveReq.TlsFingerprint
	} else if clearStaleTlsFP {
		meta["tls_fp"] = ""
	}
	if hash != "" {
		meta["hwid_hash"] = hash
	}
	return meta
}

// trackEstimatedHwid lists a device that sent no HWID. Best effort and
// display-only: estimated rows are excluded from every limit count.
//
// Matching uses multi-signal scoring instead of a blind 15-minute overwrite:
// compatible rows absorb app bumps and quiet network changes (incrementing
// seen_count and net_changes), while conflicting OS major versions, formats,
// languages, TLS fingerprints, or concurrent networks stay separate rows.
func trackEstimatedHwid(db *gorm.DB, subID string, req HwidRequest) {
	hash := estimatedHwidHash(req)
	if hash == "" {
		return
	}
	var known int64
	if err := db.Model(&model.ClientRecord{}).Where("sub_id = ?", subID).Count(&known).Error; err != nil || known == 0 {
		return
	}
	netPrefix := ipPrefixLabel(req.ClientIP)
	now := time.Now().UnixMilli()
	err := db.Transaction(func(tx *gorm.DB) error {
		var rows []model.ClientHwid
		if err := tx.Where("sub_id = ? AND estimated = ?", subID, true).
			Order("last_seen DESC").Order("id DESC").Find(&rows).Error; err != nil {
			return err
		}
		for i := range rows {
			if rows[i].HwidHash == hash {
				if rows[i].Blocked {
					return nil
				}
				meta := buildEstimatedMeta(&rows[i], req, netPrefix, "", now)
				return tx.Model(&model.ClientHwid{}).Where("id = ?", rows[i].Id).Updates(meta).Error
			}
		}
		bestIdx := -1
		bestScore := estimatedMatchThreshold - 1
		for i := range rows {
			if rows[i].Blocked {
				continue
			}
			sc := scoreEstimatedMatch(rows[i], req, hash, netPrefix, now)
			if sc > bestScore {
				bestScore = sc
				bestIdx = i
			}
		}
		if bestIdx >= 0 {
			meta := buildEstimatedMeta(&rows[bestIdx], req, netPrefix, hash, now)
			return tx.Model(&model.ClientHwid{}).Where("id = ?", rows[bestIdx].Id).Updates(meta).Error
		}
		return tx.Create(&model.ClientHwid{
			SubID:          subID,
			HwidHash:       hash,
			FirstSeen:      now,
			LastSeen:       now,
			UserAgent:      req.UserAgent,
			DeviceOS:       req.DeviceOS,
			OsVersion:      req.OsVersion,
			DeviceModel:    req.DeviceModel,
			ClientApp:      req.ClientApp,
			LastNetPrefix:  netPrefix,
			AcceptLang:     req.AcceptLang,
			SubFormat:      req.SubFormat,
			TlsFingerprint: req.TlsFingerprint,
			Confidence:     computeEstimatedConfidence(req, netPrefix),
			SeenCount:      1,
			NetChanges:     0,
			Estimated:      true,
		}).Error
	})
	if err != nil {
		logger.Warning("track estimated device failed:", err)
		return
	}
	pruneEstimatedHwids(db, subID, now)
}

// estimatedKindBlocked reports whether the admin blocked an estimated device
// matching this request's kind (including legacy rows stored without osMajor).
// Blocked rows are touched so the admin sees recent attempts.
func estimatedKindBlocked(db *gorm.DB, subID string, req HwidRequest) bool {
	kind := estimatedKind(req)
	if kind == "" {
		return false
	}
	kindHash := estimatedKindHash(kind)
	var rows []model.ClientHwid
	if err := db.Where("sub_id = ? AND estimated = ? AND blocked = ?", subID, true, true).Find(&rows).Error; err != nil || len(rows) == 0 {
		return false
	}
	baseKind := estimatedBaseKind(req)
	baseHash := ""
	if baseKind != "" && baseKind != kind {
		baseHash = estimatedKindHash(baseKind)
	}
	var matchedIDs []int
	for _, r := range rows {
		if strings.HasPrefix(r.HwidHash, kindHash) || (baseHash != "" && r.OsVersion == "" && strings.HasPrefix(r.HwidHash, baseHash)) {
			matchedIDs = append(matchedIDs, r.Id)
		}
	}
	if len(matchedIDs) == 0 {
		return false
	}
	now := time.Now().UnixMilli()
	_ = db.Model(&model.ClientHwid{}).
		Where("id IN ?", matchedIDs).
		Updates(map[string]any{"last_seen": now, "seen_count": gorm.Expr("seen_count + 1")}).Error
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
		return
	}
	if base := estimatedBaseKind(req); base != "" && base != kind {
		err = db.Model(&model.ClientHwid{}).
			Where("sub_id = ? AND estimated = ? AND blocked = ? AND os_version = ? AND hwid_hash LIKE ?", subID, true, false, "", estimatedKindHash(base)+"%").
			Order("last_seen DESC").Limit(1).Pluck("id", &id).Error
		if err == nil && id != 0 {
			_ = db.Where("id = ?", id).Delete(&model.ClientHwid{}).Error
		}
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

func liveNetPrefixesForSubID(db *gorm.DB, subID string) map[string]struct{} {
	process := currentXrayProcess()
	if process == nil {
		return nil
	}
	onlineIPs := process.GetLocalOnlineIPs()
	if len(onlineIPs) == 0 {
		return nil
	}
	var emails []string
	if err := db.Model(&model.ClientRecord{}).Where("sub_id = ?", subID).Pluck("email", &emails).Error; err != nil || len(emails) == 0 {
		return nil
	}
	nets := make(map[string]struct{})
	for _, email := range emails {
		for _, ip := range onlineIPs[email] {
			if p := ipPrefixLabel(ip); p != "" {
				nets[p] = struct{}{}
			}
		}
	}
	if len(nets) == 0 {
		return nil
	}
	return nets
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
	db := database.GetDB()
	var rows []model.ClientHwid
	if err := db.
		Where("sub_id = ?", subID).
		Order("last_seen DESC").
		Order("id DESC").
		Find(&rows).Error; err != nil {
		return nil, err
	}
	liveNets := liveNetPrefixesForSubID(db, subID)
	matchedNets := make(map[string]struct{}, len(liveNets))
	out := make([]ClientHwidInfo, 0, len(rows))
	for _, r := range rows {
		confidence := r.Confidence
		if r.Estimated && confidence == "" {
			confidence = computeEstimatedConfidence(reqFromHwidRow(r), r.LastNetPrefix)
		}
		activeOnNet := false
		if r.LastNetPrefix != "" && len(liveNets) > 0 {
			if _, ok := liveNets[r.LastNetPrefix]; ok {
				activeOnNet = true
				if !r.Blocked {
					matchedNets[r.LastNetPrefix] = struct{}{}
				}
			}
		}
		fp := shortHwidFingerprint(r.HwidHash)
		if r.Estimated {
			fp = shortEstimatedFingerprint(r.HwidHash)
		}
		out = append(out, ClientHwidInfo{
			Id:              r.Id,
			Blocked:         r.Blocked,
			FirstSeen:       r.FirstSeen,
			LastSeen:        r.LastSeen,
			UserAgent:       r.UserAgent,
			DeviceOS:        r.DeviceOS,
			OsVersion:       r.OsVersion,
			DeviceModel:     r.DeviceModel,
			ClientApp:       r.ClientApp,
			LastNetPrefix:   r.LastNetPrefix,
			AcceptLang:      r.AcceptLang,
			SubFormat:       r.SubFormat,
			TlsFingerprint:  r.TlsFingerprint,
			Confidence:      confidence,
			SeenCount:       max(r.SeenCount, 1),
			NetChanges:      r.NetChanges,
			ActiveOnNetwork: activeOnNet,
			Estimated:       r.Estimated,
			Fingerprint:     fp,
		})
	}
	if len(out) > 0 && len(liveNets) > 0 {
		unmatched := make([]string, 0)
		for netPrefix := range liveNets {
			if _, ok := matchedNets[netPrefix]; !ok {
				unmatched = append(unmatched, netPrefix)
			}
		}
		sort.Strings(unmatched)
		out[0].LiveNetCount = len(liveNets)
		if len(unmatched) > 0 {
			out[0].UnmatchedLiveNets = unmatched
		}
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
