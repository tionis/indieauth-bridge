package indieauth

import (
	"encoding/json"
	"strings"

	"github.com/eric/indieauth-bridge/internal/backends"
	"github.com/eric/indieauth-bridge/internal/config"
)

var SupportedScopes = []string{"profile", "email"}

func ScopeAllowed(scope string) bool {
	if scope == "" {
		return true
	}
	for _, item := range strings.Fields(scope) {
		found := false
		for _, supported := range SupportedScopes {
			if item == supported {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// IdentityAllowed reports whether a verified backend identity may sign in as
// a static profile. Usernames and emails are compared with ASCII-only case
// folding: Unicode folding would let look-alikes such as the Kelvin sign
// (U+212A) match "k". Emails count only when the provider marks them verified.
func IdentityAllowed(profile config.ProfileConfig, identity backends.Identity) bool {
	for _, subject := range profile.AllowedSubjects {
		if subject != "" && subject == identity.Subject {
			return true
		}
	}
	for _, username := range profile.AllowedUsernames {
		if username == "" {
			continue
		}
		if equalFoldASCII(username, identity.Username) || equalFoldASCII(username, identity.PreferredUsername) {
			return true
		}
	}
	if identity.EmailVerified {
		for _, email := range profile.AllowedEmails {
			if email != "" && equalFoldASCII(email, identity.Email) {
				return true
			}
		}
	}
	for _, allowed := range profile.AllowedGroups {
		for _, actual := range identity.Groups {
			if allowed != "" && allowed == actual {
				return true
			}
		}
	}
	return false
}

// equalFoldASCII compares a and b case-insensitively for ASCII letters only;
// every other byte must match exactly.
func equalFoldASCII(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		if lowerASCII(a[i]) != lowerASCII(b[i]) {
			return false
		}
	}
	return true
}

func lowerASCII(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c + ('a' - 'A')
	}
	return c
}

func ProfileObject(profile config.ProfileConfig) map[string]any {
	out := map[string]any{
		"url": profile.Me,
	}
	if profile.DisplayName != "" {
		out["name"] = profile.DisplayName
	}
	if profile.Email != "" {
		out["email"] = profile.Email
	}
	return out
}

func ProfileJSON(profile config.ProfileConfig) ([]byte, error) {
	return json.Marshal(ProfileObject(profile))
}

func DynamicProfileJSON(me string, identity backends.Identity) ([]byte, error) {
	profile := config.ProfileConfig{
		Me:          me,
		DisplayName: identity.Name,
	}
	if identity.EmailVerified {
		profile.Email = identity.Email
	}
	return ProfileJSON(profile)
}

// ProfileJSONForScope reduces stored profile JSON to what the granted scope
// allows, following IndieAuth: the profile object is released only with the
// "profile" scope, and its email only when "email" is granted as well.
// It returns nil when no profile may be released.
func ProfileJSONForScope(profileJSON []byte, scope string) ([]byte, error) {
	granted := map[string]bool{}
	for _, item := range strings.Fields(scope) {
		granted[item] = true
	}
	if len(profileJSON) == 0 || !granted["profile"] {
		return nil, nil
	}
	var profile map[string]any
	if err := json.Unmarshal(profileJSON, &profile); err != nil {
		return nil, err
	}
	if !granted["email"] {
		delete(profile, "email")
	}
	return json.Marshal(profile)
}
