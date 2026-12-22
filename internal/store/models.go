package store

import "time"

// UserRole defines a user's privilege level.
type UserRole string

const (
	RoleAdmin UserRole = "admin"
	RoleUser  UserRole = "user"
)

// UserStatus defines a user's approval lifecycle state.
type UserStatus string

const (
	UserStatusPending   UserStatus = "pending"
	UserStatusApproved  UserStatus = "approved"
	UserStatusDenied    UserStatus = "denied"
	UserStatusSuspended UserStatus = "suspended"
)

// DeviceStatus defines a device's lifecycle state.
type DeviceStatus string

const (
	DeviceStatusPending DeviceStatus = "pending"
	DeviceStatusActive  DeviceStatus = "active"
	DeviceStatusPaused  DeviceStatus = "paused"
	DeviceStatusRevoked DeviceStatus = "revoked"
	DeviceStatusDenied  DeviceStatus = "denied"
)

// FilterRuleType defines the kind of local DNS shield rule.
type FilterRuleType string

const (
	RuleBlockSuffix        FilterRuleType = "block_suffix"
	RuleBlockCIDR          FilterRuleType = "block_cidr"
	RuleSplitHorizonDomain FilterRuleType = "split_horizon_domain"
)

// User represents a local admin or Google-authenticated user.
type User struct {
	ID              string     `json:"id"`
	Email           string     `json:"email"`
	DisplayName     string     `json:"displayName"`
	Role            UserRole   `json:"role"`
	Status          UserStatus `json:"status"`
	GoogleSub       string     `json:"-"`
	GoogleEmail     string     `json:"googleEmail,omitempty"`
	GoogleLinked    bool       `json:"googleLinked"`
	HasPassword     bool       `json:"hasPassword"`
	PasswordHash    string     `json:"-"`
	TOTPSecretEnc   string     `json:"-"`
	TOTPEnabled     bool       `json:"totpEnabled"`
	PasskeyCount    int        `json:"passkeyCount"`
	DiscordMsgID    string     `json:"-"`
	DiscordChanID   string     `json:"-"`
	CreatedAt       time.Time  `json:"createdAt"`
	UpdatedAt       time.Time  `json:"updatedAt"`
	ApprovedAt      *time.Time `json:"approvedAt,omitempty"`
	ApprovedBy      string     `json:"approvedBy,omitempty"`
	LastLoginAt     *time.Time `json:"lastLoginAt,omitempty"`
	DeviceCount     int        `json:"deviceCount,omitempty"`
}

// DeviceLocalDNSMode controls when a device may bypass the Local DNS Shield.
type DeviceLocalDNSMode string

const (
	LocalDNSOff    DeviceLocalDNSMode = "off"
	LocalDNSLAN    DeviceLocalDNSMode = "lan"
	LocalDNSAlways DeviceLocalDNSMode = "always"
)

// ParseDeviceLocalDNSMode normalizes and validates a DeviceLocalDNSMode string.
func ParseDeviceLocalDNSMode(raw string) (DeviceLocalDNSMode, bool) {
	switch DeviceLocalDNSMode(raw) {
	case LocalDNSOff:
		return LocalDNSOff, true
	case LocalDNSLAN:
		return LocalDNSLAN, true
	case LocalDNSAlways:
		return LocalDNSAlways, true
	default:
		return "", false
	}
}

// Device represents a registered client device with a unique DNS token and virtual IP.
type Device struct {
	ID             string             `json:"id"`
	UserID         string             `json:"userId"`
	OwnerEmail     string             `json:"ownerEmail,omitempty"`
	OwnerName      string             `json:"ownerName,omitempty"`
	Name           string             `json:"name"`
	Platform       string             `json:"platform"`
	Token          string             `json:"token"`
	VirtualIP      string             `json:"virtualIp"`
	PiholeHostname string             `json:"piholeHostname"`
	Status         DeviceStatus       `json:"status"`
	AllowLocalDNS  bool               `json:"allowLocalDns"`
	LocalDNSMode   DeviceLocalDNSMode `json:"localDnsMode"`
	QueryCount     int64              `json:"queryCount"`
	LastSeenAt     *time.Time         `json:"lastSeenAt,omitempty"`
	DiscordMsgID   string             `json:"-"`
	DiscordChanID  string             `json:"-"`
	CreatedAt      time.Time          `json:"createdAt"`
	UpdatedAt      time.Time          `json:"updatedAt"`
	ApprovedAt     *time.Time         `json:"approvedAt,omitempty"`
	ApprovedBy     string             `json:"approvedBy,omitempty"`
}

// EffectiveLocalDNSMode returns the device's normalized LocalDNSMode, falling back to AllowLocalDNS.
func (d Device) EffectiveLocalDNSMode() DeviceLocalDNSMode {
	if mode, ok := ParseDeviceLocalDNSMode(string(d.LocalDNSMode)); ok {
		return mode
	}
	if d.AllowLocalDNS {
		return LocalDNSAlways
	}
	return LocalDNSOff
}

// WebAuthnCredential stores an encrypted serialized go-webauthn credential.
type WebAuthnCredential struct {
	ID                string     `json:"id"`
	UserID            string     `json:"userId"`
	Name              string     `json:"name"`
	CredentialID      string     `json:"credentialId"`
	CredentialJSONEnc string     `json:"-"`
	CreatedAt         time.Time  `json:"createdAt"`
	LastUsedAt        *time.Time `json:"lastUsedAt,omitempty"`
}

// RecoveryCode stores a hashed single-use MFA recovery code.
type RecoveryCode struct {
	ID        string     `json:"id"`
	UserID    string     `json:"userId"`
	CodeHash  string     `json:"-"`
	UsedAt    *time.Time `json:"usedAt,omitempty"`
	CreatedAt time.Time  `json:"createdAt"`
}

// Session tracks an authenticated or MFA-pending browser session.
type Session struct {
	ID          string    `json:"id"`
	UserID      string    `json:"userId"`
	TokenHash   string    `json:"-"`
	CSRFToken   string    `json:"-"`
	MFAPending  bool      `json:"mfaPending"`
	MFAVerified bool      `json:"mfaVerified"`
	IPAddress   string    `json:"ipAddress"`
	UserAgent   string    `json:"userAgent"`
	CreatedAt   time.Time `json:"createdAt"`
	ExpiresAt   time.Time `json:"expiresAt"`
}

// FilterRule stores a dynamic local DNS shield rule.
type FilterRule struct {
	ID        string         `json:"id"`
	RuleType  FilterRuleType `json:"ruleType"`
	Value     string         `json:"value"`
	Comment   string         `json:"comment"`
	Enabled   bool           `json:"enabled"`
	CreatedAt time.Time      `json:"createdAt"`
	UpdatedAt time.Time      `json:"updatedAt"`
}

// AuditLog records security-relevant events.
type AuditLog struct {
	ID         int64     `json:"id"`
	ActorID    string    `json:"actorId,omitempty"`
	ActorEmail string    `json:"actorEmail,omitempty"`
	Action     string    `json:"action"`
	TargetType string    `json:"targetType,omitempty"`
	TargetID   string    `json:"targetId,omitempty"`
	IPAddress  string    `json:"ipAddress,omitempty"`
	Details    string    `json:"details,omitempty"`
	CreatedAt  time.Time `json:"createdAt"`
}

// DeviceQueryDelta is used for batched non-blocking stats updates from dnsrelay.
type DeviceQueryDelta struct {
	Token      string
	CountDelta int64
	LastSeen   time.Time
}

// BlockedProbeRecord represents a persisted DoT/DoH stealth probe drop event.
type BlockedProbeRecord struct {
	ID        int64     `json:"id"`
	Timestamp time.Time `json:"timestamp"`
	IP        string    `json:"ip"`
	Protocol  string    `json:"protocol"`
	SNI       string    `json:"sni"`
	Reason    string    `json:"reason"`
}
